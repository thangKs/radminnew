use std::net::Ipv4Addr;
use tokio::sync::mpsc;

pub const ADAPTER_NAME: &str = "RadminNew LAN";

pub struct TunHandle {
    #[cfg(windows)]
    session: Option<std::sync::Arc<wintun::Session>>,
    pub active: bool,
    pub status_note: String,
}

impl TunHandle {
    pub fn disabled(note: impl Into<String>) -> Self {
        Self {
            #[cfg(windows)]
            session: None,
            active: false,
            status_note: note.into(),
        }
    }

    /// Injects a decrypted IPv4 packet into the virtual network adapter.
    pub fn write_packet(&self, data: &[u8]) {
        #[cfg(windows)]
        if let Some(ref session) = self.session {
            if data.len() <= u16::MAX as usize {
                if let Ok(mut pkt) = session.allocate_send_packet(data.len() as u16) {
                    pkt.bytes_mut().copy_from_slice(data);
                    session.send_packet(pkt);
                }
            }
        }
        #[cfg(not(windows))]
        let _ = data;
    }

    pub fn shutdown(&self) {
        #[cfg(windows)]
        if let Some(ref session) = self.session {
            let _ = session.shutdown();
        }
    }
}

#[cfg(windows)]
pub fn start_tun(
    virtual_ip: Ipv4Addr,
    mtu: u16,
    no_tun: bool,
) -> (TunHandle, mpsc::Receiver<Vec<u8>>) {
    let (tx, rx) = mpsc::channel::<Vec<u8>>(1024);

    if no_tun {
        return (
            TunHandle::disabled("Chế độ --no-tun (chỉ test kết nối & ping)"),
            rx,
        );
    }

    let dll_path = find_wintun_dll();
    let Some(dll_path) = dll_path else {
        return (
            TunHandle::disabled(
                "Thiếu wintun.dll — chạy scripts/download-wintun.ps1 để tải tự động",
            ),
            rx,
        );
    };

    let wintun = match unsafe { wintun::load_from_path(&dll_path) } {
        Ok(w) => w,
        Err(e) => {
            return (
                TunHandle::disabled(format!("Không load được wintun.dll: {e}")),
                rx,
            );
        }
    };

    let adapter = match wintun::Adapter::open(&wintun, ADAPTER_NAME)
        .or_else(|_| wintun::Adapter::create(&wintun, ADAPTER_NAME, "RadminNew", None))
    {
        Ok(a) => a,
        Err(e) => {
            return (
                TunHandle::disabled(format!(
                    "Không tạo được card mạng ảo (cần chạy bằng Administrator): {e}"
                )),
                rx,
            );
        }
    };

    if let Err(e) = configure_windows_interface(ADAPTER_NAME, virtual_ip, mtu) {
        tracing::warn!("Configure interface warning: {e}");
    }
    ensure_windows_firewall_rule();

    let session = match adapter.start_session(wintun::MAX_RING_CAPACITY) {
        Ok(s) => std::sync::Arc::new(s),
        Err(e) => {
            return (
                TunHandle::disabled(format!("Không khởi động được Wintun session: {e}")),
                rx,
            );
        }
    };

    let reader_session = session.clone();
    std::thread::spawn(move || {
        // Keep adapter alive for the lifetime of the reader thread
        let _adapter_guard = adapter;
        while let Ok(pkt) = reader_session.receive_blocking() {
            let bytes = pkt.bytes().to_vec();
            if tx.blocking_send(bytes).is_err() {
                break;
            }
        }
    });

    (
        TunHandle {
            session: Some(session),
            active: true,
            status_note: format!("Wintun đang chạy ({virtual_ip}/24, MTU {mtu})"),
        },
        rx,
    )
}

#[cfg(not(windows))]
pub fn start_tun(
    _virtual_ip: Ipv4Addr,
    _mtu: u16,
    _no_tun: bool,
) -> (TunHandle, mpsc::Receiver<Vec<u8>>) {
    let (_tx, rx) = mpsc::channel::<Vec<u8>>(16);
    (
        TunHandle::disabled("Wintun chỉ hỗ trợ Windows (chế độ test)"),
        rx,
    )
}

#[cfg(windows)]
fn find_wintun_dll() -> Option<std::path::PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("wintun.dll"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("wintun.dll"));
        candidates.push(cwd.join("wintun").join("bin").join("amd64").join("wintun.dll"));
    }
    candidates.into_iter().find(|p| p.exists())
}

#[cfg(windows)]
fn configure_windows_interface(name: &str, ip: Ipv4Addr, mtu: u16) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let ip_str = ip.to_string();
    let status = Command::new("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "interface",
            "ipv4",
            "set",
            "address",
            &format!("name={name}"),
            "source=static",
            &format!("addr={ip_str}"),
            "mask=255.255.255.0",
        ])
        .status()
        .map_err(|e| e.to_string())?;

    if !status.success() {
        return Err(format!("netsh set address exited with {status}"));
    }

    let _ = Command::new("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "interface",
            "ipv4",
            "set",
            "subinterface",
            name,
            &format!("mtu={mtu}"),
            "store=active",
        ])
        .status();

    Ok(())
}

#[cfg(windows)]
fn ensure_windows_firewall_rule() {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let exe_str = exe.to_string_lossy().to_string();
    let _ = Command::new("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            "name=RadminNew P2P",
        ])
        .output();
    let _ = Command::new("netsh")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            "name=RadminNew P2P",
            "dir=in",
            "action=allow",
            &format!("program={exe_str}"),
            "protocol=UDP",
            "profile=any",
            "enable=yes",
        ])
        .output();
}
