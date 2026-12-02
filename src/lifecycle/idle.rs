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

    pub(super) async fn stop_members(&self) {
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
}
