use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

pub const USAGE: &str = "\
net-radar - Windows per-process network connections TUI and CLI

Usage:
  net-radar          Launch interactive TUI (1s refresh)
  net-radar --once   Print plain-text connection table and exit
  net-radar help     Show this help message
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Tui,
    Once,
    Help,
}

pub fn parse_args<I, S>(args: I) -> Result<Command, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let items: Vec<String> = args.into_iter().map(Into::into).collect();
    match items.as_slice() {
        [] => Ok(Command::Tui),
        [flag] if flag == "--once" => Ok(Command::Once),
        [flag] if flag == "help" || flag == "-h" || flag == "--help" => Ok(Command::Help),
        _ => Err(format!(
            "invalid arguments: {}\n\n{USAGE}",
            items.join(" ")
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Proto {
    Tcp,
    Tcp6,
    Udp,
    Udp6,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "TCP",
            Proto::Tcp6 => "TCP6",
            Proto::Udp => "UDP",
            Proto::Udp6 => "UDP6",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Conn {
    pub proto: Proto,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub state: String,
    pub pid: u32,
    pub process: String,
    pub tx_bps: Option<f64>,
    pub rx_bps: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortMode {
    Process,
    State,
    Rate,
}

impl SortMode {
    pub fn next(self) -> Self {
        match self {
            SortMode::Process => SortMode::State,
            SortMode::State => SortMode::Rate,
            SortMode::Rate => SortMode::Process,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SortMode::Process => "process",
            SortMode::State => "state",
            SortMode::Rate => "rate ↓",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Rates {
    pub tx_bps: f64,
    pub rx_bps: f64,
}

#[derive(Debug, Default)]
pub struct RateMeter {
    prev: HashMap<u32, (u64, u64)>,
}

impl RateMeter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(
        &mut self,
        totals: &HashMap<u32, (u64, u64)>,
        elapsed_secs: f64,
    ) -> HashMap<u32, Rates> {
        let mut out = HashMap::with_capacity(totals.len());
        let valid_dt = elapsed_secs.is_finite() && elapsed_secs > 0.0;
        for (&pid, &(tx, rx)) in totals {
            let (prev_tx, prev_rx) = self.prev.insert(pid, (tx, rx)).unwrap_or((0, 0));
            if valid_dt {
                let d_tx = tx.saturating_sub(prev_tx) as f64;
                let d_rx = rx.saturating_sub(prev_rx) as f64;
                out.insert(
                    pid,
                    Rates {
                        tx_bps: d_tx / elapsed_secs,
                        rx_bps: d_rx / elapsed_secs,
                    },
                );
            } else {
                out.insert(pid, Rates::default());
            }
        }
        out
    }
}

pub fn decode_port(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

pub fn decode_ipv4(raw: u32) -> Ipv4Addr {
    Ipv4Addr::from(raw.to_ne_bytes())
}

pub fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

pub fn human_rate(bps: f64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

    if !bps.is_finite() || bps <= 0.0 {
        return "0 B/s".into();
    }
    if bps < KIB {
        format!("{bps:.0} B/s")
    } else if bps < MIB {
        format!("{:.1} KiB/s", bps / KIB)
    } else if bps < GIB {
        format!("{:.1} MiB/s", bps / MIB)
    } else {
        format!("{:.1} GiB/s", bps / GIB)
    }
}

pub fn parse_etw_packet(event_id: u16, payload: &[u8]) -> Option<(u32, u64, bool)> {
    let is_send = match event_id {
        10 | 26 | 42 | 58 => true,
        11 | 27 | 43 | 59 => false,
        _ => return None,
    };
    if payload.len() < 8 {
        return None;
    }
    let pid = u32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let size = u32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]) as u64;
    Some((pid, size, is_send))
}

pub fn filter_conns<'a>(
    conns: &'a [Conn],
    hide_loopback_listen: bool,
    query: &str,
) -> Vec<&'a Conn> {
    let q = query.trim().to_ascii_lowercase();
    conns
        .iter()
        .filter(|c| {
            if hide_loopback_listen
                && (c.state == "LISTEN"
                    || c.local_addr.is_loopback()
                    || c.remote_addr.is_loopback())
            {
                return false;
            }
            if !q.is_empty() && !c.process.to_ascii_lowercase().contains(&q) {
                return false;
            }
            true
        })
        .collect()
}

pub fn sort_conns(conns: &mut [&Conn], mode: SortMode) {
    conns.sort_by(|a, b| match mode {
        SortMode::Process => a
            .process
            .to_ascii_lowercase()
            .cmp(&b.process.to_ascii_lowercase())
            .then_with(|| a.pid.cmp(&b.pid))
            .then_with(|| a.proto.cmp(&b.proto))
            .then_with(|| a.local_port.cmp(&b.local_port)),
        SortMode::State => a
            .state
            .cmp(&b.state)
            .then_with(|| {
                a.process
                    .to_ascii_lowercase()
                    .cmp(&b.process.to_ascii_lowercase())
            })
            .then_with(|| a.pid.cmp(&b.pid)),
        SortMode::Rate => {
            let total_a = match (a.tx_bps, a.rx_bps) {
                (Some(t), Some(r)) => Some(t + r),
                _ => None,
            };
            let total_b = match (b.tx_bps, b.rx_bps) {
                (Some(t), Some(r)) => Some(t + r),
                _ => None,
            };
            match (total_a, total_b) {
                (Some(xa), Some(xb)) => xb.total_cmp(&xa),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            }
            .then_with(|| {
                a.process
                    .to_ascii_lowercase()
                    .cmp(&b.process.to_ascii_lowercase())
            })
            .then_with(|| a.pid.cmp(&b.pid))
        }
    });
}

pub fn format_endpoint(addr: IpAddr, port: u16) -> String {
    match addr {
        IpAddr::V4(ip) => format!("{ip}:{port}"),
        IpAddr::V6(ip) => format!("[{ip}]:{port}"),
    }
}

pub fn format_rate_cell(rate: Option<f64>) -> String {
    match rate {
        Some(bps) => human_rate(bps),
        None => "—".into(),
    }
}

pub fn format_plain_table(conns: &[&Conn], note: Option<&str>) -> String {
    let mut out = String::new();
    if let Some(msg) = note {
        let _ = writeln!(out, "{msg}");
    }
    let _ = writeln!(
        out,
        "{:<5}  {:<26}  {:<26}  {:<12}  {:>6}  {:<22}  {:>10}  {:>10}",
        "PROTO", "LOCAL", "REMOTE", "STATE", "PID", "PROCESS", "↑/s", "↓/s"
    );
    for c in conns {
        let local = format_endpoint(c.local_addr, c.local_port);
        let remote = format_endpoint(c.remote_addr, c.remote_port);
        let state = if c.state.is_empty() { "-" } else { &c.state };
        let up = format_rate_cell(c.tx_bps);
        let down = format_rate_cell(c.rx_bps);
        let _ = writeln!(
            out,
            "{:<5}  {:<26}  {:<26}  {:<12}  {:>6}  {:<22}  {:>10}  {:>10}",
            c.proto.as_str(),
            local,
            remote,
            state,
            c.pid,
            c.process,
            up,
            down
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[allow(clippy::too_many_arguments)]
    fn sample_conn(
        proto: Proto,
        local: IpAddr,
        remote: IpAddr,
        state: &str,
        pid: u32,
        process: &str,
        tx_bps: Option<f64>,
        rx_bps: Option<f64>,
    ) -> Conn {
        Conn {
            proto,
            local_addr: local,
            local_port: 12345,
            remote_addr: remote,
            remote_port: 443,
            state: state.into(),
            pid,
            process: process.into(),
            tx_bps,
            rx_bps,
        }
    }

    #[test]
    fn decode_port_network_byte_order() {
        assert_eq!(decode_port(0x5000), 80);
        assert_eq!(decode_port(0xBB01), 443);
        assert_eq!(decode_port(0), 0);
        assert_eq!(decode_port(0x001F_5000), 80);
    }

    #[test]
    fn decode_ipv4_native_endian_bytes() {
        assert_eq!(decode_ipv4(0x0100_007F), Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(decode_ipv4(0x0000_0000), Ipv4Addr::new(0, 0, 0, 0));
    }

    #[test]
    fn tcp_state_name_maps_all_known_states() {
        assert_eq!(tcp_state_name(1), "CLOSED");
        assert_eq!(tcp_state_name(2), "LISTEN");
        assert_eq!(tcp_state_name(3), "SYN_SENT");
        assert_eq!(tcp_state_name(4), "SYN_RCVD");
        assert_eq!(tcp_state_name(5), "ESTABLISHED");
        assert_eq!(tcp_state_name(6), "FIN_WAIT1");
        assert_eq!(tcp_state_name(7), "FIN_WAIT2");
        assert_eq!(tcp_state_name(8), "CLOSE_WAIT");
        assert_eq!(tcp_state_name(9), "CLOSING");
        assert_eq!(tcp_state_name(10), "LAST_ACK");
        assert_eq!(tcp_state_name(11), "TIME_WAIT");
        assert_eq!(tcp_state_name(12), "DELETE_TCB");
        assert_eq!(tcp_state_name(0), "UNKNOWN");
        assert_eq!(tcp_state_name(99), "UNKNOWN");
    }

    #[test]
    fn rate_meter_computes_bytes_delta_over_elapsed() {
        let mut meter = RateMeter::new();
        let mut t1 = HashMap::new();
        t1.insert(100, (1024, 2048));
        let r1 = meter.update(&t1, 1.0);
        assert_eq!(
            r1.get(&100),
            Some(&Rates {
                tx_bps: 1024.0,
                rx_bps: 2048.0
            })
        );

        let mut t2 = HashMap::new();
        t2.insert(100, (2560, 4096));
        let r2 = meter.update(&t2, 2.0);
        assert_eq!(
            r2.get(&100),
            Some(&Rates {
                tx_bps: 768.0,
                rx_bps: 1024.0
            })
        );
    }

    #[test]
    fn rate_meter_handles_zero_elapsed_and_reset() {
        let mut meter = RateMeter::new();
        let mut t = HashMap::new();
        t.insert(42, (500, 500));
        assert_eq!(
            meter.update(&t, 0.0).get(&42),
            Some(&Rates {
                tx_bps: 0.0,
                rx_bps: 0.0
            })
        );
        t.insert(42, (100, 200));
        assert_eq!(
            meter.update(&t, 1.0).get(&42),
            Some(&Rates {
                tx_bps: 0.0,
                rx_bps: 0.0
            })
        );
    }

    #[test]
    fn human_rate_formats_units() {
        assert_eq!(human_rate(0.0), "0 B/s");
        assert_eq!(human_rate(512.0), "512 B/s");
        assert_eq!(human_rate(1536.0), "1.5 KiB/s");
        assert_eq!(human_rate(2.5 * 1024.0 * 1024.0), "2.5 MiB/s");
        assert_eq!(human_rate(3.0 * 1024.0 * 1024.0 * 1024.0), "3.0 GiB/s");
    }

    #[test]
    fn parse_etw_packet_extracts_pid_size_direction() {
        let mut buf = [0u8; 16];
        buf[0..4].copy_from_slice(&4242u32.to_ne_bytes());
        buf[4..8].copy_from_slice(&1500u32.to_ne_bytes());
        assert_eq!(parse_etw_packet(10, &buf), Some((4242, 1500, true)));
        assert_eq!(parse_etw_packet(11, &buf), Some((4242, 1500, false)));
        assert_eq!(parse_etw_packet(26, &buf), Some((4242, 1500, true)));
        assert_eq!(parse_etw_packet(27, &buf), Some((4242, 1500, false)));
        assert_eq!(parse_etw_packet(42, &buf), Some((4242, 1500, true)));
        assert_eq!(parse_etw_packet(43, &buf), Some((4242, 1500, false)));
        assert_eq!(parse_etw_packet(58, &buf), Some((4242, 1500, true)));
        assert_eq!(parse_etw_packet(59, &buf), Some((4242, 1500, false)));
        assert_eq!(parse_etw_packet(12, &buf), None);
        assert_eq!(parse_etw_packet(10, &buf[..7]), None);
    }

    #[test]
    fn filter_conns_hides_loopback_and_listen_and_matches_query() {
        let v4_lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let v6_lo = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let ext = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let conns = vec![
            sample_conn(Proto::Tcp, v4_lo, v4_lo, "ESTABLISHED", 10, "local.exe", None, None),
            sample_conn(Proto::Tcp6, v6_lo, v6_lo, "ESTABLISHED", 11, "v6local.exe", None, None),
            sample_conn(Proto::Tcp, ext, ext, "LISTEN", 12, "server.exe", None, None),
            sample_conn(Proto::Tcp, ext, ext, "ESTABLISHED", 13, "Brave.exe", Some(10.0), Some(50.0)),
            sample_conn(Proto::Udp, ext, ext, "", 14, "discord.exe", Some(5.0), Some(5.0)),
        ];

        let filtered = filter_conns(&conns, true, "");
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0].pid, 13);
        assert_eq!(filtered[1].pid, 14);

        let queried = filter_conns(&conns, false, "brave");
        assert_eq!(queried.len(), 1);
        assert_eq!(queried[0].pid, 13);
    }

    #[test]
    fn sort_conns_by_process_state_and_rate() {
        let ext = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let conns = [
            sample_conn(Proto::Tcp, ext, ext, "TIME_WAIT", 1, "zeta.exe", Some(10.0), Some(20.0)),
            sample_conn(Proto::Tcp, ext, ext, "ESTABLISHED", 2, "Alpha.exe", None, None),
            sample_conn(Proto::Tcp, ext, ext, "CLOSE_WAIT", 3, "beta.exe", Some(100.0), Some(200.0)),
        ];
        let mut refs: Vec<&Conn> = conns.iter().collect();

        sort_conns(&mut refs, SortMode::Process);
        let procs: Vec<&str> = refs.iter().map(|c| c.process.as_str()).collect();
        assert_eq!(procs, vec!["Alpha.exe", "beta.exe", "zeta.exe"]);

        sort_conns(&mut refs, SortMode::State);
        let states: Vec<&str> = refs.iter().map(|c| c.state.as_str()).collect();
        assert_eq!(states, vec!["CLOSE_WAIT", "ESTABLISHED", "TIME_WAIT"]);

        sort_conns(&mut refs, SortMode::Rate);
        let pids: Vec<u32> = refs.iter().map(|c| c.pid).collect();
        assert_eq!(pids, vec![3, 1, 2]);
    }

    #[test]
    fn parse_args_variants() {
        assert_eq!(parse_args::<[&str; 0], &str>([]).unwrap(), Command::Tui);
        assert_eq!(parse_args(["--once"]).unwrap(), Command::Once);
        assert_eq!(parse_args(["help"]).unwrap(), Command::Help);
        assert!(parse_args(["--bad"]).is_err());
    }
}
