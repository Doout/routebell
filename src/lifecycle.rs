//! Per-group admission, wake, idle stop and operator intent.
mod idle;
mod maintenance;
pub(crate) mod observe;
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
use serde::{Deserialize, Serialize};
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
    /// Returns true when the backend actually stopped or paused this member.
    async fn stop(&self, member: &str) -> Result<bool, String>;
}

pub struct Member {
    pub project: String,
    pub compose_service: String,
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
    MultipleProjects,
    UnknownMember,
    Maintenance,
    Full,
    Deadline,
    Backend(String),
}

impl AdmissionError {
    pub fn status_code(&self) -> u16 {
        match self {
            Self::MultipleProjects => 409,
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
            Self::MultipleProjects => f.write_str("group spans multiple Compose projects"),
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub members: Vec<String>,
    pub can_wake: bool,
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub slept_at: Option<time::OffsetDateTime>,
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

impl Wake {
    fn error(&self, member: Option<usize>) -> Option<String> {
        let errors = self.errors.lock().unwrap();
        match member {
            Some(i) => errors[i].clone(),
            None => errors.iter().flatten().next().cloned(),
        }
    }
}

struct State {
    retired: bool,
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
    slept_at: Option<time::OffsetDateTime>,
}

#[derive(Serialize, Deserialize)]
struct SleepRecord {
    members: BTreeMap<String, Vec<String>>,
    #[serde(with = "time::serde::rfc3339")]
    at: time::OffsetDateTime,
}

pub struct Group {
    pub(crate) log: std::sync::OnceLock<Arc<crate::ingress::AccessLog>>,
    enrollment: BTreeMap<String, Vec<String>>,
    sleep_marker: PathBuf,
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

pub struct ActivityGuard {
    group: Arc<Group>,
    pub wake_role: &'static str,
}

impl Drop for ActivityGuard {
    fn drop(&mut self) {
        let mut state = self.group.state.lock().unwrap();
        state.active -= 1;
        if state.active == 0 {
            state.idle_since = Instant::now();
            if state.driver_waiting_for_drain {
                self.group.driver.notify_one();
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
        let mut enrollment: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for member in &members {
            enrollment
                .entry(member.project.clone())
                .or_default()
                .push(member.compose_service.clone());
        }
        for names in enrollment.values_mut() {
            names.sort();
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
        let sleep_marker = state_dir.join(format!("{name}.slept"));
        let slept_at = match crate::storage::read_json::<SleepRecord>(&sleep_marker) {
            Ok(record) => record
                .filter(|record| record.members == enrollment)
                .map(|record| record.at),
            Err(error) => {
                eprintln!("could not load last sleep for {name}: {error:#}");
                None
            }
        };
        let group = Arc::new(Self {
            log: Default::default(),
            enrollment,
            sleep_marker,
            name,
            backend,
            policy,
            nodes,
            index,
            order,
            intent,
            intent_lock: Default::default(),
            state: Mutex::new(State {
                retired: false,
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
                slept_at,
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

    /// Stop accepting work while in-flight forwards from this discovery generation drain.
    pub(crate) async fn retire(&self) {
        let _serial = self.intent_lock.lock().await;
        self.state.lock().unwrap().retired = true;
        self.changed.send_replace(());
        self.driver.notify_one();
    }

    pub(crate) fn has_activity(&self) -> bool {
        let state = self.state.lock().unwrap();
        state.active > 0 || state.waiters > 0
    }

    pub fn snapshot(&self) -> Snapshot {
        self.snapshot_locked(&self.state.lock().unwrap())
    }

    fn snapshot_locked(&self, s: &State) -> Snapshot {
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
        let project = if self.enrollment.len() == 1 {
            self.enrollment.keys().next().cloned()
        } else {
            None
        };
        Snapshot {
            can_wake: !s.maintenance && project.is_some(),
            project,
            members: self.enrollment.values().flatten().cloned().collect(),
            slept_at: s.slept_at,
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
        self.admit_with(member, "http", || ())
            .await
            .map(|(guard, ())| guard)
    }

    /// Hold a running caller awake while it uses another managed service.
    /// A caller still doing its startup work must be able to contact a dependency.
    pub fn outbound_activity(self: &Arc<Self>) -> Result<ActivityGuard, AdmissionError> {
        let mut state = self.state.lock().unwrap();
        if state.retired || state.maintenance || matches!(state.phase, Phase::Stopping) {
            return Err(AdmissionError::Maintenance);
        }
        state.active += 1;
        Ok(ActivityGuard {
            group: self.clone(),
            wake_role: "ready",
        })
    }

    /// Pin the discovered destination while its readiness and admission share the same lock.
    pub async fn admit_with<T>(
        self: &Arc<Self>,
        member: &str,
        reason: &'static str,
        pin: impl FnOnce() -> T,
    ) -> Result<(ActivityGuard, T), AdmissionError> {
        let &i = self
            .index
            .get(member)
            .ok_or(AdmissionError::UnknownMember)?;
        self.admit_target(Some(i), reason, |_| pin()).await
    }

    #[cfg(test)]
    pub async fn wake_all(self: &Arc<Self>) -> Result<Snapshot, AdmissionError> {
        self.wake_for("api").await
    }

    pub async fn wake_for(
        self: &Arc<Self>,
        reason: &'static str,
    ) -> Result<Snapshot, AdmissionError> {
        if self.enrollment.len() != 1 {
            return Err(AdmissionError::MultipleProjects);
        }
        self.admit_target(None, reason, |s| self.snapshot_locked(s))
            .await
            .map(|(_, snapshot)| snapshot)
    }

    async fn admit_target<T>(
        self: &Arc<Self>,
        member: Option<usize>,
        reason: &'static str,
        pin: impl FnOnce(&State) -> T,
    ) -> Result<(ActivityGuard, T), AdmissionError> {
        let ready = |s: &State| match member {
            Some(i) => s.ready[i],
            None => s.phase == Phase::Awake && s.ready.iter().all(|v| *v),
        };
        {
            let mut s = self.state.lock().unwrap();
            if s.retired || s.maintenance {
                return Err(AdmissionError::Maintenance);
            }
            if ready(&s) {
                if member.is_none()
                    && let Some(log) = self.log.get()
                {
                    log.lifecycle(&self.name, "kept_awake", reason, None);
                }
                s.active += 1;
                return Ok((
                    ActivityGuard {
                        group: self.clone(),
                        wake_role: "ready",
                    },
                    pin(&s),
                ));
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
        let mut state_at_admission = "joined";
        let started = Instant::now();
        let deadline = started + self.policy.wait;
        loop {
            {
                let mut s = self.state.lock().unwrap();
                if s.retired || s.maintenance {
                    return Err(AdmissionError::Maintenance);
                }
                if Instant::now() >= deadline {
                    return Err(AdmissionError::Deadline);
                }
                if let Some(e) = attempt.as_ref().and_then(|wake| wake.error(member)) {
                    return Err(AdmissionError::Backend(e));
                }
                if ready(&s) {
                    if let Some(log) = self.log.get() {
                        log.lifecycle(
                            &self.name,
                            if state_at_admission == "started" {
                                "ready"
                            } else {
                                "joined_ready"
                            },
                            reason,
                            Some(started.elapsed().as_micros() as u64),
                        );
                    }
                    s.active += 1;
                    return Ok((
                        ActivityGuard {
                            group: self.clone(),
                            wake_role: state_at_admission,
                        },
                        pin(&s),
                    ));
                }
                match s.phase {
                    Phase::Asleep | Phase::Awake => {
                        if let Some(log) = self.log.get() {
                            log.lifecycle(&self.name, "wake", reason, None);
                        }
                        state_at_admission = "started";
                        attempt = Some(self.begin_wake(&mut s));
                    }
                    Phase::Starting => {
                        if attempt.is_none()
                            && let Some(log) = self.log.get()
                        {
                            log.lifecycle(&self.name, "joined_wake", reason, None);
                        }
                        attempt.clone_from(&s.wake);
                        if let Some(e) = attempt.as_ref().and_then(|wake| wake.error(member)) {
                            return Err(AdmissionError::Backend(e));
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
