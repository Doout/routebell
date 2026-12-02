//! Per-group admission, wake, idle stop and operator intent.
use std::{
    collections::{BTreeMap, HashMap},
    fmt, fs, io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use async_trait::async_trait;
use serde::Serialize;
use tokio::{
    sync::{Notify, watch},
    task::JoinSet,
    time::{Instant, sleep_until, timeout_at},
};

#[async_trait]
pub trait Backend: Send + Sync + 'static {
    /// Idempotent for a member that is already running.
    async fn start(&self, member: &str) -> Result<(), String>;
    /// Return when the destination passes its readiness check.
    async fn ready(&self, member: &str) -> Result<(), String>;
    /// Idempotent for an already stopped member.
    async fn stop(&self, member: &str) -> Result<(), String>;
}

pub struct Member {
    pub name: String,
    pub dependencies: Vec<String>,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub idle: Duration,
    pub wait: Duration,
    pub max_waiters: usize,
}

#[derive(Debug)]
pub enum AdmissionError {
    UnknownMember,
    Maintenance,
    Full,
    Deadline,
    Backend(String),
}

impl AdmissionError {
    pub fn status_code(&self) -> u16 {
        match self {
            Self::UnknownMember => 404,
            Self::Maintenance | Self::Backend(_) => 503,
            Self::Full => 429,
            Self::Deadline => 504,
        }
    }
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownMember => f.write_str("unknown group member"),
            Self::Maintenance => f.write_str("group is in maintenance"),
            Self::Full => f.write_str("group wake queue is full"),
            Self::Deadline => f.write_str("group admission deadline expired"),
            Self::Backend(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for AdmissionError {}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Asleep,
    Starting,
    Awake,
    Stopping,
}

#[derive(Clone, Copy, Serialize)]
pub struct MemberTiming {
    pub start_us: u64,
    pub ready_us: u64,
    /// Time from the beginning of the wake through this member's readiness.
    pub ready_at_us: u64,
}

#[derive(Serialize)]
pub struct Snapshot {
    pub name: String,
    pub state: &'static str,
    pub active: usize,
    pub waiters: usize,
    pub ready: Vec<String>,
    pub wakes: u64,
    pub stops: u64,
    pub persistent_writes: u64,
    pub timings: BTreeMap<String, MemberTiming>,
    pub last_stop_error: Option<String>,
}

struct Node {
    name: String,
    dependencies: Vec<usize>,
}

/// A waiting request keeps its own cycle result even if a new arrival has
/// already triggered recovery from a failed readiness check.
struct Wake {
    errors: Mutex<Vec<Option<String>>>,
}

struct State {
    phase: Phase,
    maintenance: bool,
    ready: Vec<bool>,
    epoch: Vec<u64>,
    wake: Option<Arc<Wake>>,
    active: usize,
    waiters: usize,
    idle_since: Instant,
    driver_waiting_for_drain: bool,
    wakes: u64,
    stops: u64,
    persistent_writes: u64,
    timings: BTreeMap<String, MemberTiming>,
    last_stop_error: Option<String>,
    retry_stop_at: Option<Instant>,
    restop: bool,
}

pub struct Group {
    name: String,
    backend: Arc<dyn Backend>,
    policy: Policy,
    nodes: Vec<Node>,
    index: HashMap<String, usize>,
    order: Vec<usize>,
    intent: PathBuf,
    intent_lock: tokio::sync::Mutex<()>,
    state: Mutex<State>,
    // Only lifecycle transitions publish here. Warm forwards take no channel action.
    changed: watch::Sender<()>,
    driver: Arc<Notify>,
}

pub struct ActivityGuard(Arc<Group>);

impl Drop for ActivityGuard {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap();
        state.active -= 1;
        if state.active == 0 {
            state.idle_since = Instant::now();
            if state.driver_waiting_for_drain {
                self.0.driver.notify_one();
            }
        }
    }
}

struct QueueSlot(Arc<Group>);

impl Drop for QueueSlot {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap();
        state.waiters -= 1;
        if state.waiters == 0 && state.driver_waiting_for_drain {
            self.0.driver.notify_one();
        }
    }
}

struct Graph {
    nodes: Vec<Node>,
    index: HashMap<String, usize>,
    order: Vec<usize>,
}

fn graph(members: Vec<Member>) -> Result<Graph, String> {
    let mut index = HashMap::new();
    for (i, member) in members.iter().enumerate() {
        if member.name.is_empty() || index.insert(member.name.clone(), i).is_some() {
            return Err(format!("empty or duplicate member name: {:?}", member.name));
        }
    }
    if index.is_empty() {
        return Err("group has no members".into());
    }
    let mut nodes = Vec::new();
    for member in members {
        let mut dependencies = Vec::new();
        for dependency in member.dependencies {
            dependencies.push(
                *index.get(&dependency).ok_or_else(|| {
                    format!("{} has unknown dependency {dependency}", member.name)
                })?,
            );
        }
        nodes.push(Node {
            name: member.name,
            dependencies,
        });
    }
    let mut order = Vec::new();
    let mut sorted = vec![false; nodes.len()];
    while order.len() < nodes.len() {
        let next = nodes
            .iter()
            .enumerate()
            .position(|(i, node)| !sorted[i] && node.dependencies.iter().all(|&d| sorted[d]))
            .ok_or("cycle in group dependencies")?;
        sorted[next] = true;
        order.push(next);
    }
    Ok(Graph {
        nodes,
        index,
        order,
    })
}

impl Group {
    pub fn new(
        name: String,
        members: Vec<Member>,
        backend: Arc<dyn Backend>,
        policy: Policy,
        state_dir: &Path,
        initially_ready: Vec<String>,
    ) -> Result<Arc<Self>, String> {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        {
            return Err("invalid group name".into());
        }
        if policy.idle.is_zero() || policy.wait.is_zero() || policy.max_waiters == 0 {
            return Err("idle interval, admission deadline and queue size must be positive".into());
        }
        let Graph {
            nodes,
            index,
            order,
        } = graph(members)?;
        let count = nodes.len();
        let mut ready = vec![false; count];
        for member in initially_ready {
            ready[*index
                .get(&member)
                .ok_or_else(|| format!("unknown initially ready member {member}"))?] = true;
        }
        // A running but blocked member still needs eventual cleanup.
        let initially_running = ready.contains(&true);
        for &i in &order {
            ready[i] &= nodes[i].dependencies.iter().all(|&d| ready[d]);
        }
        fs::create_dir_all(state_dir).map_err(|e| format!("create intent directory: {e}"))?;
        let intent = state_dir.join(format!("{name}.maintenance"));
        let maintenance = intent
            .try_exists()
            .map_err(|e| format!("read maintenance intent: {e}"))?;
        let group = Arc::new(Self {
            name,
            backend,
            policy,
            nodes,
            index,
            order,
            intent,
            intent_lock: Default::default(),
            state: Mutex::new(State {
                phase: if maintenance || initially_running {
                    Phase::Awake
                } else {
                    Phase::Asleep
                },
                maintenance,
                ready,
                epoch: vec![0; count],
                wake: None,
                active: 0,
                waiters: 0,
                idle_since: Instant::now(),
                driver_waiting_for_drain: false,
                wakes: 0,
                stops: 0,
                persistent_writes: 0,
                timings: BTreeMap::new(),
                last_stop_error: None,
                retry_stop_at: None,
                restop: false,
            }),
            changed: watch::channel(()).0,
            driver: Arc::new(Notify::new()),
        });
        tokio::spawn(Self::run_driver(
            Arc::downgrade(&group),
            group.driver.clone(),
        ));
        Ok(group)
    }

    pub fn snapshot(&self) -> Snapshot {
        let s = self.state.lock().unwrap();
        let state = if s.maintenance {
            "maintenance"
        } else {
            match s.phase {
                Phase::Asleep => "asleep",
                Phase::Starting => "starting",
                Phase::Awake => "awake",
                Phase::Stopping => "stopping",
            }
        };
        Snapshot {
            name: self.name.clone(),
            state,
            active: s.active,
            waiters: s.waiters,
            ready: self
                .nodes
                .iter()
                .enumerate()
                .filter(|(i, _)| s.ready[*i])
                .map(|(_, n)| n.name.clone())
                .collect(),
            wakes: s.wakes,
            stops: s.stops,
            persistent_writes: s.persistent_writes,
            timings: s.timings.clone(),
            last_stop_error: s.last_stop_error.clone(),
        }
    }

    /// Invalidate a missing or replaced container and its transitive dependents.
    pub fn invalidate(&self, member: &str) {
        let Some(&index) = self.index.get(member) else {
            return;
        };
        let mut s = self.state.lock().unwrap();
        let mut invalid = vec![false; self.nodes.len()];
        invalid[index] = true;
        for &i in &self.order {
            invalid[i] |= self.nodes[i].dependencies.iter().any(|&d| invalid[d]);
            if invalid[i] {
                s.ready[i] = false;
                s.epoch[i] = s.epoch[i].wrapping_add(1);
                if let Some(wake) = &s.wake {
                    wake.errors.lock().unwrap()[i] =
                        Some(format!("{} changed during wake", self.nodes[i].name));
                }
            }
        }
        self.changed.send_replace(());
    }

    /// Discovery observed a running enrollment. Enforce idle or maintenance
    /// policy even if no HTTP request triggered that start.
    pub fn external_start(&self) {
        let mut s = self.state.lock().unwrap();
        match s.phase {
            Phase::Asleep => {
                s.phase = Phase::Awake;
                s.idle_since = Instant::now();
                self.driver.notify_one();
            }
            Phase::Stopping => s.restop = true,
            Phase::Starting | Phase::Awake => {}
        }
    }

    #[cfg(test)]
    async fn admit(self: &Arc<Self>, member: &str) -> Result<ActivityGuard, AdmissionError> {
        self.admit_with(member, || ())
            .await
            .map(|(guard, ())| guard)
    }

    /// Pin the discovered destination while its readiness and admission share the same lock.
    pub async fn admit_with<T>(
        self: &Arc<Self>,
        member: &str,
        pin: impl FnOnce() -> T,
    ) -> Result<(ActivityGuard, T), AdmissionError> {
        let &i = self
            .index
            .get(member)
            .ok_or(AdmissionError::UnknownMember)?;
        {
            let mut s = self.state.lock().unwrap();
            if s.maintenance {
                return Err(AdmissionError::Maintenance);
            }
            if s.ready[i] {
                s.active += 1;
                return Ok((ActivityGuard(self.clone()), pin()));
            }
            if s.waiters >= self.policy.max_waiters {
                return Err(AdmissionError::Full);
            }
            s.waiters += 1;
        }
        // Cancellation and every return path release this reservation.
        let _slot = QueueSlot(self.clone());
        let mut changed = self.changed.subscribe();
        let mut attempt: Option<Arc<Wake>> = None;
        let deadline = Instant::now() + self.policy.wait;
        loop {
            {
                let mut s = self.state.lock().unwrap();
                if s.maintenance {
                    return Err(AdmissionError::Maintenance);
                }
                if Instant::now() >= deadline {
                    return Err(AdmissionError::Deadline);
                }
                if let Some(wake) = &attempt
                    && let Some(e) = &wake.errors.lock().unwrap()[i]
                {
                    return Err(AdmissionError::Backend(e.clone()));
                }
                if s.ready[i] {
                    s.active += 1;
                    return Ok((ActivityGuard(self.clone()), pin()));
                }
                match s.phase {
                    Phase::Asleep | Phase::Awake => {
                        attempt = Some(self.begin_wake(&mut s));
                    }
                    Phase::Starting => {
                        attempt.clone_from(&s.wake);
                        if let Some(wake) = &attempt
                            && let Some(e) = &wake.errors.lock().unwrap()[i]
                        {
                            return Err(AdmissionError::Backend(e.clone()));
                        }
                    }
                    Phase::Stopping => {}
                }
            }
            timeout_at(deadline, changed.changed())
                .await
                .map_err(|_| AdmissionError::Deadline)?
                .expect("group owns the sender");
        }
    }

    fn begin_wake(self: &Arc<Self>, s: &mut State) -> Arc<Wake> {
        let wake = Arc::new(Wake {
            errors: Mutex::new(vec![None; self.nodes.len()]),
        });
        s.phase = Phase::Starting;
        s.wakes += 1;
        s.idle_since = Instant::now();
        s.retry_stop_at = None;
        s.timings.clear();
        s.wake = Some(wake.clone());
        let (group, task_wake, ready, epoch) =
            (self.clone(), wake.clone(), s.ready.clone(), s.epoch.clone());
        tokio::spawn(async move {
            group.run_wake(task_wake, ready, epoch).await;
        });
        wake
    }

    async fn start_member(&self, i: usize, begin: Instant) -> Result<MemberTiming, String> {
        let name = &self.nodes[i].name;
        let start = Instant::now();
        let deadline = begin + self.policy.wait;
        let action = async {
            self.backend
                .start(name)
                .await
                .map_err(|e| format!("start {name}: {e}"))?;
            let started = Instant::now();
            self.backend
                .ready(name)
                .await
                .map_err(|e| format!("readiness of {name}: {e}"))?;
            let end = Instant::now();
            let micros = |d: Duration| u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
            Ok(MemberTiming {
                start_us: micros(started - start),
                ready_us: micros(end - started),
                ready_at_us: micros(end - begin),
            })
        };
        timeout_at(deadline, action)
            .await
            .map_err(|_| format!("wake deadline for {name}"))?
    }

    async fn run_wake(self: Arc<Self>, wake: Arc<Wake>, ready: Vec<bool>, epoch: Vec<u64>) {
        #[derive(Clone, Copy, PartialEq)]
        enum Job {
            Waiting,
            Running,
            Ready,
            Failed,
        }
        let mut jobs: Vec<_> = ready
            .into_iter()
            .map(|v| if v { Job::Ready } else { Job::Waiting })
            .collect();
        let mut running = JoinSet::new();
        let begin = Instant::now();
        loop {
            // Topological order lets one pass propagate a failed dependency.
            for &i in &self.order {
                if jobs[i] != Job::Waiting {
                    continue;
                }
                let node = &self.nodes[i];
                if node.dependencies.iter().any(|&d| jobs[d] == Job::Failed) {
                    jobs[i] = Job::Failed;
                    wake.errors.lock().unwrap()[i] =
                        Some(format!("dependency of {} failed", node.name));
                    self.changed.send_replace(());
                } else if node.dependencies.iter().all(|&d| jobs[d] == Job::Ready) {
                    jobs[i] = Job::Running;
                    let group = self.clone();
                    running.spawn(async move { (i, group.start_member(i, begin).await) });
                }
            }
            let Some(joined) = running.join_next().await else {
                break;
            };
            let (i, result) = match joined {
                Ok(result) => result,
                Err(error) => {
                    running.abort_all();
                    let mut errors = wake.errors.lock().unwrap();
                    for (i, job) in jobs.iter().enumerate() {
                        if *job != Job::Ready {
                            errors[i] = Some(format!("wake task failed: {error}"));
                        }
                    }
                    break;
                }
            };
            let mut s = self.state.lock().unwrap();
            if s.epoch[i] != epoch[i] {
                jobs[i] = Job::Failed;
            } else {
                match result {
                    Ok(timing) => {
                        s.ready[i] = true;
                        s.timings.insert(self.nodes[i].name.clone(), timing);
                        jobs[i] = Job::Ready;
                    }
                    Err(error) => {
                        wake.errors.lock().unwrap()[i] = Some(error);
                        jobs[i] = Job::Failed;
                    }
                }
            }
            self.changed.send_replace(());
        }
        {
            let mut s = self.state.lock().unwrap();
            s.phase = Phase::Awake;
            s.wake = None;
        }
        self.changed.send_replace(());
        self.driver.notify_one();
    }

    async fn run_driver(group: Weak<Self>, notify: Arc<Notify>) {
        enum Action {
            Park,
            Until(Instant),
            Stop,
        }
        loop {
            let Some(strong) = group.upgrade() else {
                return;
            };
            let action = {
                let mut s = strong.state.lock().unwrap();
                s.driver_waiting_for_drain = false;
                if s.phase != Phase::Awake {
                    Action::Park
                } else if s.active > 0 || s.waiters > 0 {
                    s.driver_waiting_for_drain = true;
                    Action::Park
                } else {
                    let due = s.retry_stop_at.unwrap_or_else(|| {
                        if s.maintenance {
                            Instant::now()
                        } else {
                            s.idle_since + strong.policy.idle
                        }
                    });
                    if due > Instant::now() {
                        Action::Until(due)
                    } else {
                        // Same mutex as admission: a guard either precedes this
                        // transition or the arrival joins the next wake.
                        s.phase = Phase::Stopping;
                        s.ready.fill(false);
                        s.stops += 1;
                        s.restop = false;
                        Action::Stop
                    }
                }
            };
            if matches!(action, Action::Stop) {
                strong.changed.send_replace(());
                strong.stop_members().await;
                continue;
            }
            drop(strong);
            match action {
                Action::Until(due) => tokio::select! {
                    _ = sleep_until(due) => {},
                    _ = notify.notified() => {},
                },
                Action::Park => notify.notified().await,
                Action::Stop => unreachable!(),
            }
        }
    }

    async fn stop_members(&self) {
        let mut failures = Vec::new();
        for &i in self.order.iter().rev() {
            let name = &self.nodes[i].name;
            match tokio::time::timeout(self.policy.wait, self.backend.stop(name)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => failures.push(format!("stop {name}: {e}")),
                Err(_) => failures.push(format!("stop deadline for {name}")),
            }
        }
        let mut s = self.state.lock().unwrap();
        if failures.is_empty() {
            s.phase = if s.restop {
                Phase::Awake
            } else {
                Phase::Asleep
            };
            s.last_stop_error = None;
            s.retry_stop_at = None;
        } else {
            s.phase = Phase::Awake;
            s.last_stop_error = Some(failures.join(", "));
            s.retry_stop_at = Some(Instant::now() + Duration::from_secs(1));
        }
        self.changed.send_replace(());
    }

    /// Persist intent before acknowledging it. Once maintenance starts, new
    /// requests receive 503 and existing streams can drain before stop.
    pub async fn set_maintenance(self: &Arc<Self>, enabled: bool) -> Result<(), String> {
        let group = self.clone();
        // A disconnected CLI client must not interrupt a successful disk write
        // between marker creation/removal and publishing operator intent in memory.
        tokio::spawn(async move {
            let _serial = group.intent_lock.lock().await;
            let needs_write = group.state.lock().unwrap().maintenance != enabled;
            if needs_write {
                let path = group.intent.clone();
                tokio::task::spawn_blocking(move || write_intent(&path, enabled))
                    .await
                    .map_err(|e| e.to_string())?
                    .map_err(|e| format!("persist maintenance intent: {e}"))?;
                let mut s = group.state.lock().unwrap();
                s.maintenance = enabled;
                if enabled && s.phase == Phase::Asleep {
                    s.phase = Phase::Awake;
                }
                s.persistent_writes += 1;
                s.retry_stop_at = None;
                s.last_stop_error = None;
            }
            group.changed.send_replace(());
            group.driver.notify_one();
            Ok::<(), String>(())
        })
        .await
        .map_err(|e| e.to_string())??;
        if enabled {
            let deadline = Instant::now() + self.policy.wait;
            let mut changed = self.changed.subscribe();
            loop {
                {
                    let s = self.state.lock().unwrap();
                    if !s.maintenance || s.phase == Phase::Asleep {
                        break;
                    }
                    if let Some(e) = &s.last_stop_error {
                        return Err(e.clone());
                    }
                }
                timeout_at(deadline, changed.changed())
                    .await
                    .map_err(|_| "maintenance persisted; stop still pending".to_string())?
                    .expect("group owns the sender");
            }
        }
        Ok(())
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.driver.notify_one();
    }
}

fn write_intent(path: &Path, enabled: bool) -> io::Result<()> {
    if enabled {
        // File existence is the complete intent. O_CREAT is atomic here.
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?
            .sync_all()?;
    } else {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    fs::File::open(path.parent().expect("intent is in state directory"))?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::HashSet,
        sync::atomic::{AtomicUsize, Ordering},
    };
    use tokio::{sync::Semaphore, task::yield_now, time::advance};

    #[derive(Default)]
    struct Fake {
        calls: Mutex<Vec<String>>,
        gates: Mutex<HashMap<String, Arc<Semaphore>>>,
        fail_once: Mutex<HashSet<String>>,
    }

    impl Fake {
        fn hold(&self, call: &str) -> Arc<Semaphore> {
            let gate = Arc::new(Semaphore::new(0));
            self.gates.lock().unwrap().insert(call.into(), gate.clone());
            gate
        }

        fn count(&self, call: &str) -> usize {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .filter(|&x| x == call)
                .count()
        }

        async fn perform(&self, action: &str, name: &str) -> Result<(), String> {
            let call = format!("{action}/{name}");
            self.calls.lock().unwrap().push(call.clone());
            let gate = self.gates.lock().unwrap().get(&call).cloned();
            if let Some(gate) = gate {
                gate.acquire().await.unwrap().forget();
            }
            if self.fail_once.lock().unwrap().remove(&call) {
                Err("injected failure".into())
            } else {
                Ok(())
            }
        }
    }

    #[async_trait]
    impl Backend for Fake {
        async fn start(&self, member: &str) -> Result<(), String> {
            self.perform("start", member).await
        }
        async fn ready(&self, member: &str) -> Result<(), String> {
            self.perform("ready", member).await
        }
        async fn stop(&self, member: &str) -> Result<(), String> {
            self.perform("stop", member).await
        }
    }

    static DIRECTORIES: AtomicUsize = AtomicUsize::new(0);
    struct Directory(PathBuf);

    impl Directory {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!(
                "routebell-lifecycle-{}-{}",
                std::process::id(),
                DIRECTORIES.fetch_add(1, Ordering::Relaxed)
            )))
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const POLICY: Policy = Policy {
        wait: Duration::from_secs(10),
        idle: Duration::from_secs(3),
        max_waiters: 8,
    };

    fn member(name: &str, deps: &[&str]) -> Member {
        Member {
            name: name.into(),
            dependencies: deps.iter().map(|&s| s.into()).collect(),
        }
    }

    fn setup(
        dir: &Directory,
        fake: &Arc<Fake>,
        policy: Policy,
        nodes: Vec<Member>,
        ready: &[&str],
    ) -> Arc<Group> {
        Group::new(
            "warehouse".into(),
            nodes,
            fake.clone(),
            policy,
            &dir.0,
            ready.iter().map(|&s| s.into()).collect(),
        )
        .unwrap()
    }

    fn request(
        group: &Arc<Group>,
        member: &'static str,
    ) -> tokio::task::JoinHandle<Result<ActivityGuard, AdmissionError>> {
        let group = group.clone();
        tokio::spawn(async move { group.admit(member).await })
    }

    async fn until(mut check: impl FnMut() -> bool) {
        for _ in 0..256 {
            if check() {
                return;
            }
            yield_now().await;
        }
        assert!(check(), "state transition did not run");
    }

    #[tokio::test(start_paused = true)]
    async fn shared_wake_releases_each_destination_after_its_dependencies() {
        let dir = Directory::new();
        let fake = Arc::new(Fake::default());
        let database_ready = fake.hold("ready/db");
        let inventory_ready = fake.hold("ready/inventory");
        let group = setup(
            &dir,
            &fake,
            POLICY,
            vec![
                member("catalog", &["db"]),
                member("inventory", &[]),
                member("db", &[]),
            ],
            &[],
        );
        let a = request(&group, "catalog");
        let b = request(&group, "inventory");
        let c = request(&group, "catalog");
        until(|| fake.count("ready/db") == 1 && fake.count("ready/inventory") == 1).await;
        assert_eq!(fake.count("start/catalog"), 0);
        assert_eq!(group.snapshot().waiters, 3);
        database_ready.add_permits(1);
        let a = a.await.unwrap().unwrap();
        let c = c.await.unwrap().unwrap();
        assert!(!b.is_finished());
        assert_eq!(group.snapshot().state, "starting");
        inventory_ready.add_permits(1);
        let b = b.await.unwrap().unwrap();
        for n in ["db", "catalog", "inventory"] {
            assert_eq!(fake.count(&format!("start/{n}")), 1);
        }
        assert_eq!(group.snapshot().wakes, 1);
        assert_eq!(group.snapshot().active, 3);
        drop((a, b, c));
        assert_eq!(group.snapshot().active, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn full_queue_and_cancelled_waiter_share_the_inflight_wake() {
        let dir = Directory::new();
        let fake = Arc::new(Fake::default());
        let gate = fake.hold("ready/api");
        let group = setup(
            &dir,
            &fake,
            Policy {
                max_waiters: 1,
                ..POLICY
            },
            vec![member("api", &[])],
            &[],
        );
        let a = request(&group, "api");
        until(|| fake.count("ready/api") == 1).await;
        assert!(matches!(
            group.admit("api").await,
            Err(AdmissionError::Full)
        ));
        a.abort();
        assert!(a.await.is_err());
        assert_eq!(group.snapshot().waiters, 0);
        let b = request(&group, "api");
        until(|| group.snapshot().waiters == 1).await;
        gate.add_permits(1);
        drop(b.await.unwrap().unwrap());
        assert_eq!(fake.count("start/api"), 1);
        assert_eq!(group.snapshot().waiters, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn guards_hold_streams_and_restart_idle_countdown_on_final_drop() {
        let dir = Directory::new();
        let fake = Arc::new(Fake::default());
        let group = setup(&dir, &fake, POLICY, vec![member("api", &[])], &["api"]);
        let a = group.admit("api").await.unwrap();
        let b = group.admit("api").await.unwrap();
        advance(POLICY.idle * 4).await;
        drop(a);
        advance(POLICY.idle * 4).await;
        assert_eq!(group.snapshot().active, 1);
        assert_eq!(group.snapshot().state, "awake");
        assert_eq!(group.snapshot().persistent_writes, 0);
        assert!(fake.calls.lock().unwrap().is_empty());
        drop(b);
        advance(POLICY.idle - Duration::from_millis(1)).await;
        assert_eq!(fake.count("stop/api"), 0);
        advance(Duration::from_millis(1)).await;
        until(|| group.snapshot().state == "asleep").await;
        assert_eq!(fake.count("stop/api"), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn arrival_during_stop_waits_for_one_fresh_wake() {
        let dir = Directory::new();
        let fake = Arc::new(Fake::default());
        let stopping = fake.hold("stop/api");
        let group = setup(&dir, &fake, POLICY, vec![member("api", &[])], &["api"]);
        advance(POLICY.idle).await;
        until(|| fake.count("stop/api") == 1).await;
        let a = request(&group, "api");
        until(|| group.snapshot().waiters == 1).await;
        assert_eq!(group.snapshot().state, "stopping");
        assert_eq!(fake.count("start/api"), 0);
        stopping.add_permits(1);
        drop(a.await.unwrap().unwrap());
        assert_eq!(fake.count("start/api"), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_readiness_propagates_to_dependents_and_next_request_recovers() {
        let dir = Directory::new();
        let fake = Arc::new(Fake::default());
        fake.fail_once.lock().unwrap().insert("ready/db".into());
        let group = setup(
            &dir,
            &fake,
            POLICY,
            vec![member("api", &["db"]), member("db", &[])],
            &[],
        );
        assert!(
            matches!(group.admit("api").await, Err(AdmissionError::Backend(e)) if e.contains("dependency"))
        );
        assert_eq!(fake.count("start/api"), 0);
        drop(group.admit("api").await.unwrap());
        assert_eq!(fake.count("start/api"), 1);
        assert_eq!(group.snapshot().wakes, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn never_ready_destination_has_bounded_deadline_and_recovers() {
        let dir = Directory::new();
        let fake = Arc::new(Fake::default());
        let gate = fake.hold("ready/api");
        let group = setup(&dir, &fake, POLICY, vec![member("api", &[])], &[]);
        let a = request(&group, "api");
        until(|| fake.count("ready/api") == 1).await;
        advance(POLICY.wait).await;
        assert!(matches!(a.await.unwrap(), Err(AdmissionError::Deadline)));
        until(|| group.snapshot().state != "starting").await;
        assert_eq!(group.snapshot().waiters, 0);
        gate.add_permits(1);
        drop(group.admit("api").await.unwrap());
        assert_eq!(group.snapshot().wakes, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn maintenance_survives_restart_and_restops_external_starts_until_resume() {
        let dir = Directory::new();
        let fake = Arc::new(Fake::default());
        let group = setup(&dir, &fake, POLICY, vec![member("api", &[])], &["api"]);
        group.set_maintenance(true).await.unwrap();
        assert_eq!(fake.count("stop/api"), 1);
        assert_eq!(group.snapshot().persistent_writes, 1);
        drop(group);
        let group = setup(&dir, &fake, POLICY, vec![member("api", &[])], &[]);
        until(|| fake.count("stop/api") == 2).await;
        assert!(matches!(
            group.admit("api").await,
            Err(AdmissionError::Maintenance)
        ));
        assert_eq!(fake.count("start/api"), 0);
        group.external_start();
        until(|| fake.count("stop/api") == 3).await;
        group.set_maintenance(false).await.unwrap();
        drop(group);
        let group = setup(&dir, &fake, POLICY, vec![member("api", &[])], &[]);
        assert_eq!(group.snapshot().state, "asleep");
        drop(group.admit("api").await.unwrap());
        assert_eq!(fake.count("start/api"), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn invalidation_rechecks_replacement_and_transitive_dependents() {
        let dir = Directory::new();
        let fake = Arc::new(Fake::default());
        let db_ready = fake.hold("ready/db");
        let group = setup(
            &dir,
            &fake,
            POLICY,
            vec![
                member("db", &[]),
                member("api", &["db"]),
                member("other", &[]),
            ],
            &["api", "db", "other"],
        );
        group.invalidate("db");
        assert_eq!(group.snapshot().ready, ["other"]);
        let a = request(&group, "api");
        until(|| fake.count("ready/db") == 1).await;
        group.invalidate("db");
        db_ready.add_permits(1);
        assert!(matches!(a.await.unwrap(), Err(AdmissionError::Backend(_))));
        until(|| group.snapshot().state == "awake").await;
        assert_eq!(group.snapshot().ready, ["other"]);
        db_ready.add_permits(1);
        drop(group.admit("api").await.unwrap());
        assert_eq!(fake.count("ready/db"), 2);
        assert_eq!(fake.count("start/api"), 1);
        assert_eq!(fake.count("start/other"), 0);
    }
}
