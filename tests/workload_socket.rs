use serde_json::json;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    process::{Child, Command},
    time::Duration,
};

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn workload_socket_serves_status_and_wake_with_restricted_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    fs::write(
        &config,
        json!({
            "listen":"127.0.0.1:0", "tracking":false, "admin_socket":"admin.sock",
            "workload_socket":"workloads.sock", "state_dir":"state",
            "groups":[{"name":"demo", "idle_ms":1000, "wait_ms":500, "max_waiters":1,
                "members":[{"service":"web", "upstream":"http://127.0.0.1:1"}]}],
            "routes":[{"prefix":"/", "group":"demo", "service":"web"}]
        })
        .to_string(),
    )
    .unwrap();
    let mut server = Server(
        Command::new(env!("CARGO_BIN_EXE_routebell"))
            .arg("serve")
            .arg(config)
            .spawn()
            .unwrap(),
    );
    let socket = dir.path().join("workloads.sock");
    let client = reqwest::Client::builder()
        .unix_socket(socket.clone())
        .build()
        .unwrap();
    let status = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(response) = client.get("http://localhost/status").send().await {
                break response;
            }
            assert!(server.0.try_wait().unwrap().is_none());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(status.status().is_success());
    assert_eq!(
        status.json::<serde_json::Value>().await.unwrap()["groups"],
        json!({})
    );
    assert_eq!(
        fs::metadata(socket).unwrap().permissions().mode() & 0o777,
        0o660
    );
    assert_eq!(
        fs::metadata(dir.path().join("admin.sock"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let wake = client
        .post("http://localhost/wake/demo")
        .send()
        .await
        .unwrap();
    assert_eq!(wake.status(), 404);
    assert_eq!(wake.text().await.unwrap(), "unknown or untracked group");
    for op in ["maintenance", "resume"] {
        let response = client
            .post(format!("http://localhost/{op}/demo"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 404);
        assert!(response.text().await.unwrap().is_empty());
    }
}
