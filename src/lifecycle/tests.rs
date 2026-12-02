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
    stopped: Mutex<HashSet<String>>,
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
        self.perform("start", member).await?;
        self.stopped.lock().unwrap().remove(member);
        Ok(())
    }
    async fn ready(&self, member: &str) -> Result<(), String> {
        self.perform("ready", member).await
    }
    async fn stop(&self, member: &str) -> Result<bool, String> {
        self.perform("stop", member).await?;
        Ok(self.stopped.lock().unwrap().insert(member.to_owned()))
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
        project: "project".into(),
        compose_service: name.into(),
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
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while std::time::Instant::now() < deadline {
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
    assert_eq!(group.snapshot().persistent_writes, 2);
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

#[tokio::test(start_paused = true)]
async fn group_wake_joins_traffic_and_waits_for_every_member() {
    let dir = Directory::new();
    let fake = Arc::new(Fake::default());
    let gate = fake.hold("ready/worker");
    let group = setup(
        &dir,
        &fake,
        POLICY,
        vec![member("db", &[]), member("worker", &["db"])],
        &[],
    );
    let traffic = group.admit("db").await.unwrap();
    let wake = |group: &Arc<Group>| {
        let group = group.clone();
        tokio::spawn(async move { group.wake_all().await })
    };
    let first = wake(&group);
    let second = wake(&group);
    until(|| group.snapshot().waiters == 2).await;
    gate.add_permits(1);
    for task in [first, second] {
        let snapshot = task.await.unwrap().unwrap();
        assert_eq!(snapshot.state, "awake");
        assert_eq!(snapshot.ready, ["db", "worker"]);
        assert_eq!(snapshot.wakes, 1);
    }
    assert_eq!(group.wake_all().await.unwrap().wakes, 1);
    assert_eq!(fake.count("start/worker"), 1);
    drop(traffic);
}

#[tokio::test(start_paused = true)]
async fn group_wake_recovers_partial_readiness_and_respects_maintenance() {
    let dir = Directory::new();
    let fake = Arc::new(Fake::default());
    fake.fail_once.lock().unwrap().insert("ready/worker".into());
    let group = setup(
        &dir,
        &fake,
        POLICY,
        vec![member("api", &[]), member("worker", &[])],
        &["api"],
    );
    assert!(matches!(
        group.wake_all().await,
        Err(AdmissionError::Backend(_))
    ));
    assert_eq!(group.wake_all().await.unwrap().ready.len(), 2);
    group.set_maintenance(true).await.unwrap();
    assert!(!group.snapshot().can_wake);
    assert!(matches!(
        group.wake_all().await,
        Err(AdmissionError::Maintenance)
    ));
}

#[tokio::test(start_paused = true)]
async fn sleep_history_requires_a_confirmed_transition_and_matching_compose_membership() {
    let dir = Directory::new();
    let fake = Arc::new(Fake::default());
    let api = || Member {
        compose_service: "api".into(),
        ..member("logical-api", &[])
    };
    let group = setup(&dir, &fake, POLICY, vec![api()], &[]);
    let snapshot = group.snapshot();
    assert_eq!(snapshot.project.as_deref(), Some("project"));
    assert_eq!(snapshot.members, ["api"]);
    assert!(snapshot.slept_at.is_none());
    group.wake_all().await.unwrap();
    fake.fail_once
        .lock()
        .unwrap()
        .insert("stop/logical-api".into());
    advance(POLICY.idle).await;
    until(|| group.snapshot().last_stop_error.is_some()).await;
    assert!(group.snapshot().slept_at.is_none());
    advance(Duration::from_secs(1)).await;
    until(|| group.snapshot().state == "asleep").await;
    let at = group.snapshot().slept_at.unwrap();
    drop(group);

    let group = setup(&dir, &fake, POLICY, vec![api()], &[]);
    group.set_maintenance(true).await.unwrap();
    assert_eq!(group.snapshot().slept_at, Some(at));
    assert_eq!(group.snapshot().persistent_writes, 1);
    group.set_maintenance(false).await.unwrap();
    assert_eq!(group.wake_all().await.unwrap().slept_at.unwrap(), at);
    drop(group);

    let other_project = Member {
        project: "other".into(),
        ..member("other-api", &[])
    };
    let group = setup(&dir, &fake, POLICY, vec![api(), other_project], &[]);
    let snapshot = group.snapshot();
    assert!(snapshot.slept_at.is_none());
    assert!(snapshot.project.is_none());
    assert!(!snapshot.can_wake);
    assert!(matches!(
        group.wake_all().await,
        Err(AdmissionError::MultipleProjects)
    ));
}
