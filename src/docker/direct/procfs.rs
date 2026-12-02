use anyhow::{Context, Result, ensure};
use std::{fs, io::ErrorKind, path::Path};

/// The kernel counts completed TCP segments even for connections between samples.
pub(super) fn traffic(net: &Path) -> Result<(u64, u64)> {
    let text = fs::read_to_string(net.join("snmp"))?;
    let mut lines = text.lines().filter_map(|line| line.strip_prefix("Tcp:"));
    let keys = lines
        .next()
        .context("missing TCP counters")?
        .split_whitespace();
    let values = lines
        .next()
        .context("missing TCP values")?
        .split_whitespace();
    let (mut received, mut sent) = (None, None);
    for (key, value) in keys.zip(values) {
        match key {
            "InSegs" => received = Some(value.parse()?),
            "OutSegs" => sent = Some(value.parse()?),
            _ => {}
        }
    }
    Ok((
        received.context("missing InSegs")?,
        sent.context("missing OutSegs")?,
    ))
}

#[derive(Default)]
pub(super) struct Sockets {
    pub listening: bool,
    pub pending: bool,
}

impl Sockets {
    fn scan(&mut self, rows: &str, port: u16) -> Result<()> {
        for line in rows.lines().skip(1) {
            let mut fields = line.split_whitespace().skip(1);
            let (_, local) = fields
                .next()
                .and_then(|addr| addr.rsplit_once(':'))
                .context("invalid TCP address")?;
            if u16::from_str_radix(local, 16)? != port {
                continue;
            }
            let state = fields.nth(1).context("missing TCP state")?;
            let (tx, rx) = fields
                .next()
                .and_then(|q| q.split_once(':'))
                .context("invalid TCP queues")?;
            self.listening |= state == "0A";
            // TIME_WAIT has no userspace reader. CLOSE_WAIT can still hold a half-closed request.
            self.pending |= state != "06"
                && (u64::from_str_radix(rx, 16)? != 0
                    || (state != "0A" && u64::from_str_radix(tx, 16)? != 0));
        }
        Ok(())
    }
}

pub(super) fn sockets(net: &Path, port: u16) -> Result<Sockets> {
    let mut result = Sockets::default();
    let tcp = fs::read_to_string(net.join("tcp"))?;
    ensure!(tcp.contains("local_address"), "invalid proc TCP table");
    result.scan(&tcp, port)?;
    match fs::read_to_string(net.join("tcp6")) {
        Ok(rows) => result.scan(&rows, port)?,
        Err(e) if e.kind() == ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_live_queues_on_the_selected_port_wake_the_service() {
        let mut sockets = Sockets::default();
        sockets.scan("header\n 0: 00:25E0 00:0000 0A 0:0\n 1: 00:25E0 00:ABCD 06 0:1\n 2: 00:1234 00:ABCD 01 0:10", 9696).unwrap();
        assert!(sockets.listening && !sockets.pending);
        sockets
            .scan("header\n 0: 00:25E0 00:ABCD 08 0:20", 9696)
            .unwrap();
        assert!(sockets.pending);
    }
}
