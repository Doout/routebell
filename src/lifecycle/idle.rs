use super::{Group, Phase};
use std::{
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::{
    sync::Notify,
    time::{Instant, sleep_until},
};

impl Group {
    pub(super) async fn run_driver(group: Weak<Self>, notify: Arc<Notify>) {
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
                if s.retired || s.phase != Phase::Awake {
                    Action::Park
                } else if s.active > 0 || s.waiters > 0 {
                    if let Some(log) = strong.log.get() {
                        log.lifecycle(
                            &strong.name,
                            "kept_awake",
                            if s.active > 0 {
                                "active_connections"
                            } else {
                                "waiting_requests"
                            },
                            None,
                        );
                    }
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

    pub(super) async fn stop_members(&self) {
        let mut failures = Vec::new();
        let mut transitioned = false;
        for &i in self.order.iter().rev() {
            let name = &self.nodes[i].name;
            match tokio::time::timeout(self.policy.wait, self.backend.stop(name)).await {
                Ok(Ok(changed)) => transitioned |= changed,
                Ok(Err(e)) => failures.push(format!("stop {name}: {e}")),
                Err(_) => failures.push(format!("stop deadline for {name}")),
            }
        }
        let record = if transitioned && failures.is_empty() && !self.state.lock().unwrap().restop {
            let at = time::OffsetDateTime::now_utc();
            let path = self.sleep_marker.clone();
            let entry = super::SleepRecord {
                at,
                members: self.enrollment.clone(),
            };
            let result =
                tokio::task::spawn_blocking(move || crate::storage::save_json(&path, &entry))
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|r| r.map_err(|e| e.to_string()));
            Some((at, result))
        } else {
            None
        };
        let mut s = self.state.lock().unwrap();
        if failures.is_empty() {
            s.phase = if s.restop {
                Phase::Awake
            } else {
                Phase::Asleep
            };
            s.last_stop_error = None;
            if let Some((when, result)) = record {
                if let Some(log) = self.log.get() {
                    log.lifecycle(
                        &self.name,
                        "slept",
                        if s.maintenance {
                            "maintenance"
                        } else {
                            "idle_timeout"
                        },
                        None,
                    );
                }
                s.slept_at = Some(when);
                match result {
                    Ok(()) => s.persistent_writes += 1,
                    Err(error) => {
                        eprintln!("could not persist sleep time for {}: {error}", self.name);
                        s.last_stop_error = Some(format!("persist last sleep: {error}"));
                    }
                }
            }
            s.retry_stop_at = None;
        } else {
            s.phase = Phase::Awake;
            s.last_stop_error = Some(failures.join(", "));
            s.retry_stop_at = Some(Instant::now() + Duration::from_secs(1));
        }
        self.changed.send_replace(());
    }
}
