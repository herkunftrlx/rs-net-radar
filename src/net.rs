use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use rs_net_radar::{Conn, Proto, decode_ipv4, decode_port, tcp_state_name};
use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, GetNameInfoW, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, NI_MAXHOST,
    NI_NAMEREQD, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_IN6_0, WSACleanup, WSADATA,
    WSAStartup, socklen_t,
};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::PWSTR;

const MAX_TABLE_RETRIES: usize = 8;

struct ProcessHandle(HANDLE);

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: Owns the handle returned by OpenProcess.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

struct WsaGuard {
    active: bool,
}

impl WsaGuard {
    fn init() -> Result<Self, i32> {
        let mut data = WSADATA::default();
        // SAFETY: Initializes WinSock 2.2 on this process (refcounted by OS).
        let rc = unsafe { WSAStartup(0x0202, &mut data) };
        if rc == 0 {
            Ok(Self { active: true })
        } else {
            Err(rc)
        }
    }
}

impl Drop for WsaGuard {
    fn drop(&mut self) {
        if self.active {
            // SAFETY: Matches a successful WSAStartup call.
            let _ = unsafe { WSACleanup() };
        }
    }
}

pub fn resolve_process_name(pid: u32, cache: &mut HashMap<u32, String>) -> String {
    if pid == 0 {
        return "Idle".into();
    }
    if pid == 4 {
        return "System".into();
    }
    if let Some(cached) = cache.get(&pid) {
        return cached.clone();
    }
    let name = query_process_name(pid).unwrap_or_else(|| "?".into());
    cache.insert(pid, name.clone());
    name
}

fn query_process_name(pid: u32) -> Option<String> {
    // SAFETY: Opens process with minimal read-only query privilege.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let handle = ProcessHandle(raw);
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` holds `len` UTF-16 code units and `len` is updated with written length.
    unsafe {
        QueryFullProcessImageNameW(
            handle.0,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .ok()?;
    }
    let full = String::from_utf16_lossy(&buf[..len as usize]);
    let file_name = Path::new(&full)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or(full);
    Some(file_name)
}

fn fetch_aligned_table(mut call: impl FnMut(Option<*mut c_void>, &mut u32) -> u32) -> Result<Vec<u8>, String> {
    let mut size: u32 = 0;
    let first = call(None, &mut size);
    if first != ERROR_INSUFFICIENT_BUFFER.0 && first != NO_ERROR.0 {
        return Err(format!("table size probe failed with Win32 error {first}"));
    }
    for _ in 0..MAX_TABLE_RETRIES {
        let byte_len = (size as usize).max(size_of::<u32>());
        let words = byte_len.div_ceil(size_of::<u64>());
        let mut aligned = vec![0u64; words];
        let mut actual_size = (words * size_of::<u64>()) as u32;
        let rc = call(Some(aligned.as_mut_ptr().cast::<c_void>()), &mut actual_size);
        if rc == NO_ERROR.0 {
            let mut bytes = Vec::with_capacity(actual_size as usize);
            for w in &aligned {
                bytes.extend_from_slice(&w.to_ne_bytes());
            }
            bytes.truncate(actual_size as usize);
            return Ok(bytes);
        }
        if rc == ERROR_INSUFFICIENT_BUFFER.0 {
            size = actual_size;
            continue;
        }
        return Err(format!("table query failed with Win32 error {rc}"));
    }
    Err("table kept growing during retries".into())
}

fn read_table_rows<T: Copy>(buf: &[u8]) -> Vec<T> {
    if buf.len() < size_of::<u32>() {
        return Vec::new();
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = size_of::<T>();
    let offset = size_of::<u32>();
    let available = buf.len().saturating_sub(offset) / row_size;
    let n = count.min(available);
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let ptr = buf[offset + i * row_size..].as_ptr().cast::<T>();
        // SAFETY: Bounds checked above (`offset + n * row_size <= buf.len()`) and `read_unaligned` tolerates any alignment.
        out.push(unsafe { ptr.read_unaligned() });
    }
    out
}

pub fn enumerate_connections(cache: &mut HashMap<u32, String>) -> Result<Vec<Conn>, String> {
    let mut conns = Vec::new();

    // TCP IPv4
    let tcp4 = fetch_aligned_table(|ptr, size| {
        // SAFETY: Standard size-probe pattern for GetExtendedTcpTable.
        unsafe { GetExtendedTcpTable(ptr, size, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0) }
    })?;
    for row in read_table_rows::<MIB_TCPROW_OWNER_PID>(&tcp4) {
        conns.push(Conn {
            proto: Proto::Tcp,
            local_addr: IpAddr::V4(decode_ipv4(row.dwLocalAddr)),
            local_port: decode_port(row.dwLocalPort),
            remote_addr: IpAddr::V4(decode_ipv4(row.dwRemoteAddr)),
            remote_port: decode_port(row.dwRemotePort),
            state: tcp_state_name(row.dwState).into(),
            pid: row.dwOwningPid,
            process: resolve_process_name(row.dwOwningPid, cache),
            tx_bps: None,
            rx_bps: None,
        });
    }

    // TCP IPv6
    let tcp6 = fetch_aligned_table(|ptr, size| {
        // SAFETY: Standard size-probe pattern for GetExtendedTcpTable.
        unsafe { GetExtendedTcpTable(ptr, size, false, AF_INET6.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0) }
    })?;
    for row in read_table_rows::<MIB_TCP6ROW_OWNER_PID>(&tcp6) {
        conns.push(Conn {
            proto: Proto::Tcp6,
            local_addr: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
            local_port: decode_port(row.dwLocalPort),
            remote_addr: IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)),
            remote_port: decode_port(row.dwRemotePort),
            state: tcp_state_name(row.dwState).into(),
            pid: row.dwOwningPid,
            process: resolve_process_name(row.dwOwningPid, cache),
            tx_bps: None,
            rx_bps: None,
        });
    }

    // UDP IPv4
    let udp4 = fetch_aligned_table(|ptr, size| {
        // SAFETY: Standard size-probe pattern for GetExtendedUdpTable.
        unsafe { GetExtendedUdpTable(ptr, size, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0) }
    })?;
    for row in read_table_rows::<MIB_UDPROW_OWNER_PID>(&udp4) {
        conns.push(Conn {
            proto: Proto::Udp,
            local_addr: IpAddr::V4(decode_ipv4(row.dwLocalAddr)),
            local_port: decode_port(row.dwLocalPort),
            remote_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            remote_port: 0,
            state: String::new(),
            pid: row.dwOwningPid,
            process: resolve_process_name(row.dwOwningPid, cache),
            tx_bps: None,
            rx_bps: None,
        });
    }

    // UDP IPv6
    let udp6 = fetch_aligned_table(|ptr, size| {
        // SAFETY: Standard size-probe pattern for GetExtendedUdpTable.
        unsafe { GetExtendedUdpTable(ptr, size, false, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0) }
    })?;
    for row in read_table_rows::<MIB_UDP6ROW_OWNER_PID>(&udp6) {
        conns.push(Conn {
            proto: Proto::Udp6,
            local_addr: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
            local_port: decode_port(row.dwLocalPort),
            remote_addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            remote_port: 0,
            state: String::new(),
            pid: row.dwOwningPid,
            process: resolve_process_name(row.dwOwningPid, cache),
            tx_bps: None,
            rx_bps: None,
        });
    }

    Ok(conns)
}

fn should_lookup_dns(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_loopback() && !v4.is_multicast(),
        IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_loopback() && !v6.is_multicast(),
    }
}

fn resolve_ptr_sync(ip: IpAddr) -> Option<String> {
    let mut host = vec![0u16; NI_MAXHOST as usize];
    let rc = match ip {
        IpAddr::V4(v4) => {
            let sa = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.octets()),
                    },
                },
                sin_zero: [0; 8],
            };
            // SAFETY: `sa` is initialized for AF_INET with exact size `size_of::<SOCKADDR_IN>()`.
            unsafe {
                GetNameInfoW(
                    (&sa as *const SOCKADDR_IN).cast::<SOCKADDR>(),
                    socklen_t(size_of::<SOCKADDR_IN>() as i32),
                    Some(&mut host),
                    None,
                    NI_NAMEREQD as i32,
                )
            }
        }
        IpAddr::V6(v6) => {
            let sa = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: v6.octets() },
                },
                Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
            };
            // SAFETY: `sa` is initialized for AF_INET6 with exact size `size_of::<SOCKADDR_IN6>()`.
            unsafe {
                GetNameInfoW(
                    (&sa as *const SOCKADDR_IN6).cast::<SOCKADDR>(),
                    socklen_t(size_of::<SOCKADDR_IN6>() as i32),
                    Some(&mut host),
                    None,
                    NI_NAMEREQD as i32,
                )
            }
        }
    };
    if rc != 0 {
        return None;
    }
    let nul = host.iter().position(|&c| c == 0).unwrap_or(host.len());
    if nul == 0 {
        None
    } else {
        Some(String::from_utf16_lossy(&host[..nul]))
    }
}

pub struct ReverseDns {
    tx: Sender<IpAddr>,
    rx: Receiver<(IpAddr, Option<String>)>,
    cache: HashMap<IpAddr, Option<String>>,
    pending: HashSet<IpAddr>,
}

impl ReverseDns {
    pub fn start() -> Self {
        let (req_tx, req_rx) = mpsc::channel::<IpAddr>();
        let (res_tx, res_rx) = mpsc::channel::<(IpAddr, Option<String>)>();
        thread::spawn(move || {
            let Ok(_wsa) = WsaGuard::init() else {
                return;
            };
            while let Ok(ip) = req_rx.recv() {
                let host = resolve_ptr_sync(ip);
                if res_tx.send((ip, host)).is_err() {
                    break;
                }
            }
        });
        Self {
            tx: req_tx,
            rx: res_rx,
            cache: HashMap::new(),
            pending: HashSet::new(),
        }
    }

    pub fn drain(&mut self) -> bool {
        let mut drained = false;
        while let Ok((ip, host)) = self.rx.try_recv() {
            self.pending.remove(&ip);
            self.cache.insert(ip, host);
            drained = true;
        }
        drained
    }

    pub fn request(&mut self, ip: IpAddr) {
        if !should_lookup_dns(ip) || self.cache.contains_key(&ip) || self.pending.contains(&ip) {
            return;
        }
        if self.tx.send(ip).is_ok() {
            self.pending.insert(ip);
        }
    }

    pub fn get(&self, ip: IpAddr) -> Option<&str> {
        self.cache.get(&ip).and_then(|opt| opt.as_deref())
    }
}
