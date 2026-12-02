use crate::ingress::AccessLog;
use std::sync::{Arc, Mutex};
use tokio::time::{Duration, Instant};

struct State {
    active: usize,
    idle_since: Option<Instant>,
    sleeping: bool,
}

/// Models an idle policy from forwarded connections. Has no Docker handle.
pub(crate) struct Observer {
    name: String,
    idle: Duration,
    log: Arc<AccessLog>,
    state: Mutex<State>,
}

impl Observer {
    pub fn new(name: String, idle: Duration, running: bool, log: Arc<AccessLog>) -> Arc<Self> {
        if running {
            log.lifecycle(&name, "observation_started", "enrollment", None);
        }
        Arc::new(Self {
            name,
            idle,
            log,
            state: Mutex::new(State {
                active: 0,
                idle_since: running.then(Instant::now),
                sleeping: false,
            }),
        })
    }

    fn due(&self, state: &mut State) {
        if !state.sleeping
            && state.active == 0
            && state.idle_since.is_some_and(|t| t.elapsed() >= self.idle)
        {
            state.sleeping = true;
            self.log
                .lifecycle(&self.name, "would_sleep", "idle_timeout", None);
        }
    }

    pub fn tick(&self) {
        self.due(&mut self.state.lock().unwrap());
    }

    pub fn activity(self: &Arc<Self>, reason: &'static str) -> Observation {
        let mut s = self.state.lock().unwrap();
        self.due(&mut s);
        if s.sleeping {
            self.log.lifecycle(&self.name, "would_wake", reason, None);
            s.sleeping = false;
        } else if s.idle_since.is_none() && s.active == 0 {
            self.log
                .lifecycle(&self.name, "observation_started", reason, None);
        }
        s.active += 1;
        Observation(self.clone())
    }
}

pub(crate) struct Observation(Arc<Observer>);

impl Drop for Observation {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap();
        state.active -= 1;
        if state.active == 0 {
            state.idle_since = Some(Instant::now());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn only_the_last_closed_connection_starts_the_idle_clock() {
        let idle = Duration::from_secs(10);
        let observer = Observer::new(
            "group".into(),
            idle,
            true,
            Arc::new(AccessLog::new().unwrap()),
        );
        tokio::time::advance(idle).await;
        observer.tick();
        assert!(observer.state.lock().unwrap().sleeping);
        let first = observer.activity("http");
        let second = observer.activity("tcp");
        drop(first);
        tokio::time::advance(idle).await;
        observer.tick();
        assert!(!observer.state.lock().unwrap().sleeping);
        drop(second);
        observer.tick();
        assert!(!observer.state.lock().unwrap().sleeping);
        tokio::time::advance(idle).await;
        observer.tick();
        assert!(observer.state.lock().unwrap().sleeping);
    }
}
