use super::{Group, MemberTiming, Phase, State, Wake};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::{
    task::JoinSet,
    time::{Instant, timeout_at},
};

impl Group {
    pub(super) fn begin_wake(self: &Arc<Self>, s: &mut State) -> Arc<Wake> {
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
}
