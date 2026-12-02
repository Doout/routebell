use crate::{
    config::TcpRoute,
    docker::{Destination, Docker},
};
use anyhow::{Context, Result};
use std::{sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream},
    task::JoinSet,
};

pub(super) struct Listener {
    listener: TcpListener,
    destination: Arc<Destination>,
    peers: Vec<Arc<Destination>>,
}

pub(super) async fn bind(routes: Vec<TcpRoute>, docker: &Docker) -> Result<Vec<Listener>> {
    let mut bound = Vec::new();
    for route in routes {
        let socket = if route.listen.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        socket.set_reuseaddr(true)?;
        // The always-on proxy can start before Docker restores the managed gateway.
        #[cfg(target_os = "linux")]
        if route.listen.is_ipv4() {
            socket2::SockRef::from(&socket).set_freebind_v4(true)?;
        } else {
            socket2::SockRef::from(&socket).set_freebind_v6(true)?;
        }
        socket
            .bind(route.listen)
            .with_context(|| format!("bind TCP route {}", route.listen))?;
        let listener = socket.listen(1024)?;
        let destination = docker.destinations[&route.service].clone();
        let peers = docker
            .destinations
            .values()
            .filter(|d| {
                d.network() == destination.network()
                    && (d.group.get().is_some() || d.observer.get().is_some())
            })
            .cloned()
            .collect();
        bound.push(Listener {
            listener,
            destination,
            peers,
        });
    }
    Ok(bound)
}

pub(super) async fn serve(bound: Vec<Listener>) -> Result<()> {
    let mut listeners = JoinSet::new();
    for Listener {
        listener,
        destination: dest,
        peers,
    } in bound
    {
        listeners.spawn(async move {
            let mut clients = JoinSet::new();
            let shutdown = super::shutdown();
            tokio::pin!(shutdown);
            loop {
                tokio::select! {
                    result = listener.accept(), if clients.len() < 4096 => {
                        let (client, peer) = result?;
                        let source = peers.iter().find(|d| d.instance.load().as_ref().and_then(|i| i.address).is_some_and(|a| a.ip() == peer.ip()))
                            .cloned();
                        let dest = dest.clone();
                        clients.spawn(async move {
                            let _source_guard = match source.as_ref().and_then(|d| d.group.get()?.upgrade()).map(|g| g.outbound_activity()).transpose() {
                                Ok(guard) => guard,
                                Err(_) => return,
                            };
                            let _outbound = source.as_ref().and_then(|d| d.observer.get()).map(|o|o.activity("outbound_tcp"));
                            if let Err(e) = forward(client, &dest).await {
                                eprintln!("TCP route {}: {e:#}", dest.spec.service);
                            }
                        });
                    }
                    Some(_) = clients.join_next() => {}
                    _ = &mut shutdown => break,
                }
            }
            Ok::<_, std::io::Error>(())
        });
    }
    while let Some(result) = listeners.join_next().await {
        result??;
    }
    Ok(())
}

async fn forward(mut client: TcpStream, dest: &Destination) -> Result<()> {
    let pin = || dest.instance.load_full().and_then(|i| i.address);
    let (_guard, origin) = if let Some(group) = dest.group.get().and_then(|g| g.upgrade()) {
        let (guard, origin) = group.admit_with(&dest.spec.service, "tcp", pin).await?;
        (Some(guard), origin)
    } else {
        (None, pin())
    };
    let _observation = dest.observer.get().map(|o| o.activity("tcp"));
    let mut upstream = tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect(origin.context("backend unavailable")?),
    )
    .await??;
    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}
