use super::{Group, Phase};
use std::{fs, io, path::Path, sync::Arc};
use tokio::time::{Instant, timeout_at};

impl Group {
    /// Persist intent before acknowledging it. Once maintenance starts, new
    /// requests receive 503 and existing streams can drain before stop.
    pub async fn set_maintenance(self: &Arc<Self>, enabled: bool) -> Result<(), String> {
        let group = self.clone();
        // A disconnected CLI client must not interrupt a successful disk write
        // between marker creation/removal and publishing operator intent in memory.
        tokio::spawn(async move {
            let _serial = group.intent_lock.lock().await;
            let needs_write = {
                let state = group.state.lock().unwrap();
                if state.retired {
                    return Err("discovered enrollment retired".into());
                }
                state.maintenance != enabled
            };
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
                    if s.retired {
                        return Err("discovered enrollment retired".into());
                    }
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
