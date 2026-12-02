//! Per-group admission, wake, idle stop and operator intent.
mod idle;
mod maintenance;
#[cfg(test)]
mod tests;
mod wake;

use std::{
    collections::{BTreeMap, HashMap},
    fmt, fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use serde::Serialize;
use tokio::{
    sync::{Notify, watch},
    time::{Instant, timeout_at},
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
}

impl Drop for Group {
    fn drop(&mut self) {
        self.driver.notify_one();
    }
}
