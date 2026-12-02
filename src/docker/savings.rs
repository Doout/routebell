use super::{Docker, Instance};
use crate::ingress::{AccessLog, Record};
use reqwest::Method;
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::time::Instant;

const PERIOD: Duration = Duration::from_secs(30);

fn working_set(stats: &Value) -> Option<u64> {
    let mem = &stats["memory_stats"];
    let used = mem["usage"].as_u64()?;
    let cache = mem["stats"]["total_inactive_file"]
        .as_u64()
        .or_else(|| mem["stats"]["inactive_file"].as_u64())
        .unwrap_or(0);
    Some(used.saturating_sub(cache))
}

#[derive(Default)]
struct Member {
    previous: Option<Arc<Instance>>,
    baseline: Option<u64>,
}

#[derive(Default)]
struct Sample {
    members: usize,
    paused: usize,
    stopped: usize,
    missing_memory: usize,
    freed: u64,
    uncertain: bool,
}

impl Sample {
    fn record(&mut self, member: &Member, now: Option<&Arc<Instance>>) {
        self.members += 1;
        let Some(current) = now else {
            self.uncertain = true;
            return;
        };
        if !member
            .previous
            .as_ref()
            .is_some_and(|p| Arc::ptr_eq(p, current))
            || !(current.running || current.paused || current.stopped)
        {
            self.uncertain = true;
        }
        if current.paused {
            self.paused += 1;
        }
        if current.stopped {
            self.stopped += 1;
            if let Some(bytes) = member.baseline {
                self.freed += bytes;
            } else {
                self.missing_memory += 1;
            }
        }
    }

    fn state(&self) -> &'static str {
        if self.uncertain {
            "unknown"
        } else if self.stopped == self.members {
            "stopped"
        } else if self.paused == self.members {
            "paused"
        } else if self.paused + self.stopped == self.members {
            "hybrid"
        } else {
            "running"
        }
    }
}

impl Docker {
    async fn memory(&self, id: &str) -> Option<u64> {
        let response = self
            .request(
                Method::GET,
                &format!("/containers/{id}/stats?stream=false&one-shot=true"),
            )
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .ok()?
            .error_for_status()
            .ok()?;
        working_set(&response.json().await.ok()?)
    }

    pub(crate) async fn sample_savings(self: Arc<Self>, log: Arc<AccessLog>) {
        let mut members = BTreeMap::<String, Member>::new();
        let mut last = Instant::now();
        loop {
            let at = Instant::now();
            let interval = at - last;
            let mut groups = BTreeMap::<&str, Sample>::new();
            for (name, dest) in &self.destinations {
                let current = dest.instance.load_full();
                if dest.group.get().is_none() && !current.as_ref().is_some_and(|i| i.direct) {
                    members.remove(name);
                    continue;
                }
                let history = members.entry(name.clone()).or_default();
                let sample = groups.entry(&dest.group_name).or_default();
                if history.previous.as_ref().and_then(|i| i.docker_id.as_ref())
                    != current.as_ref().and_then(|i| i.docker_id.as_ref())
                {
                    history.baseline = None;
                }
                sample.record(history, current.as_ref());
                if let Some(instance) = &current
                    && instance.running
                    && let Some(id) = &instance.docker_id
                    && let Some(bytes) = self.memory(id).await
                    && dest
                        .instance
                        .load()
                        .as_ref()
                        .is_some_and(|i| Arc::ptr_eq(i, instance))
                {
                    history.baseline = Some(bytes);
                }
                history.previous = current;
            }
            if interval >= PERIOD && interval <= PERIOD * 3 {
                for (group, s) in groups {
                    log.emit(Record::Insight(json!({"event":"savings_sample","group":group,
                        "interval_ms":interval.as_millis(),"state":s.state(),
                        "freed_bytes_estimate":(!s.uncertain && s.missing_memory==0).then_some(s.freed)})));
                }
            }
            last = at;
            tokio::time::sleep(PERIOD).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(sample: &mut Sample, paused: bool, stopped: bool, baseline: Option<u64>) {
        let current = Arc::new(Instance {
            docker_id: Some("test".into()),
            address: None,
            origin: None,
            running: !paused && !stopped,
            stopped,
            direct: false,
            paused,
            resumed: false,
        });
        let member = Member {
            previous: Some(current.clone()),
            baseline,
        };
        sample.record(&member, Some(&current));
    }

    #[test]
    fn hybrid_credits_only_known_stopped_working_sets() {
        let mut s = Sample::default();
        record(&mut s, true, false, Some(4096));
        assert_eq!((s.state(), s.freed), ("paused", 0));
        record(&mut s, false, true, Some(1024));
        assert_eq!((s.state(), s.freed), ("hybrid", 1024));
        record(&mut s, false, true, None);
        assert_eq!(s.missing_memory, 1);
        s.record(&Member::default(), None);
        assert_eq!(s.state(), "unknown");
    }

    #[test]
    fn working_set_respects_both_cgroup_versions() {
        for key in ["total_inactive_file", "inactive_file"] {
            assert_eq!(
                working_set(&json!({"memory_stats":{"usage":1024,"stats":{key:128}}})),
                Some(896)
            );
        }
        assert_eq!(working_set(&json!({})), None);
    }
}
