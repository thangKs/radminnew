use crate::tun::{start_tun, TunHandle};
use futures_util::{SinkExt, StreamExt};
use radminnew_protocol::{
    build_udp_packet, ipv4_dst, is_lan_broadcast_or_multicast, ClientControlMsg, PacketType,
    PeerInfo, RoomCipher, ServerControlMsg, UdpHeader, DEFAULT_MTU,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::{lookup_host, UdpSocket},
    sync::{broadcast, mpsc, RwLock},
};
use tokio_tungstenite::{connect_async, tungstenite::Message};
use tracing::{info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerUiState {
    pub peer_id: u16,
    pub username: String,
    pub virtual_ip: String,
    pub mode: String, // "P2P" | "Relay" | "Self" | "Connecting"
    pub ping_ms: Option<u64>,
    pub public_udp: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientSnapshot {
    pub connected: bool,
    pub connecting: bool,
    pub server_addr: String,
    pub room_code: Option<String>,
    pub room_name: Option<String>,
    pub username: String,
    pub my_peer_id: Option<u16>,
    pub my_virtual_ip: Option<String>,
    pub my_public_udp: Option<String>,
    pub tun_active: bool,
    pub tun_status: String,
    pub lan_broadcast_enabled: bool,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub peers: Vec<PeerUiState>,
    pub logs: Vec<String>,
    pub last_error: Option<String>,
}

impl Default for ClientSnapshot {
    fn default() -> Self {
        Self {
            connected: false,
            connecting: false,
            server_addr: "127.0.0.1:7331".to_string(),
            room_code: None,
            room_name: None,
            username: default_username(),
            my_peer_id: None,
            my_virtual_ip: None,
            my_public_udp: None,
            tun_active: false,
            tun_status: "Chưa kết nối".to_string(),
            lan_broadcast_enabled: true,
            tx_bytes: 0,
            rx_bytes: 0,
            peers: Vec::new(),
            logs: vec!["Sẵn sàng. Tạo phòng hoặc nhập mã phòng để chơi LAN.".to_string()],
            last_error: None,
        }
    }
}

fn default_username() -> String {
    std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "Player".to_string())
}

#[derive(Debug, Clone)]
pub enum ConnectAction {
    Create {
        mode: String, // "easytier" | "p2p_auto" | "custom_server"
        server_addr: String,
        room_name: String,
        password: String,
        username: String,
    },
    Join {
        mode: String, // "easytier" | "p2p_auto" | "custom_server"
        server_addr: String,
        room_code: String,
        password: String,
        username: String,
    },
}

pub(crate) struct PeerRuntime {
    pub info: PeerInfo,
    pub public_udp6: Option<SocketAddr>,
    pub direct_addr: Option<SocketAddr>,
    pub peer_socket: Option<Arc<tokio::net::UdpSocket>>,
    pub last_p2p_seen: Option<Instant>,
    pub last_heard: Instant,
    pub ping_ms: Option<u64>,
}

impl PeerRuntime {
    pub fn is_p2p_alive(&self) -> bool {
        match (self.direct_addr, self.last_p2p_seen) {
            (Some(_), Some(t)) => t.elapsed() < Duration::from_secs(10),
            _ => false,
        }
    }
}

pub struct EngineManager {
    pub no_tun: bool,
    state: RwLock<ClientSnapshot>,
    active_task: RwLock<Option<tokio::task::JoinHandle<()>>>,
    shutdown_tx: RwLock<Option<tokio::sync::oneshot::Sender<()>>>,
    active_tun: RwLock<Option<Arc<TunHandle>>>,
    events_tx: broadcast::Sender<ClientSnapshot>,
}

impl EngineManager {
    pub fn new(no_tun: bool) -> Arc<Self> {
        let (events_tx, _) = broadcast::channel(64);
        Arc::new(Self {
            no_tun,
            state: RwLock::new(ClientSnapshot::default()),
            active_task: RwLock::new(None),
            shutdown_tx: RwLock::new(None),
            active_tun: RwLock::new(None),
            events_tx,
        })
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ClientSnapshot> {
        self.events_tx.subscribe()
    }

    pub async fn snapshot(&self) -> ClientSnapshot {
        self.state.read().await.clone()
    }

    async fn emit(&self) {
        let snap = self.state.read().await.clone();
        let _ = self.events_tx.send(snap);
    }

    pub(crate) async fn push_log(&self, line: impl Into<String>) {
        let mut s = self.state.write().await;
        let msg = line.into();
        info!("{msg}");
        s.logs.push(msg);
        if s.logs.len() > 80 {
            let excess = s.logs.len() - 80;
            s.logs.drain(0..excess);
        }
        let snap = s.clone();
        drop(s);
        let _ = self.events_tx.send(snap);
    }

    pub async fn disconnect(&self) {
        if let Some(tx) = self.shutdown_tx.write().await.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.active_task.write().await.take() {
            let abort_handle = handle.abort_handle();
            if tokio::time::timeout(Duration::from_millis(600), handle)
                .await
                .is_err()
            {
                abort_handle.abort();
            }
        }
        if let Some(tun) = self.active_tun.write().await.take() {
            tun.shutdown();
        }
        {
            let mut s = self.state.write().await;
            s.connected = false;
            s.connecting = false;
            s.room_code = None;
            s.room_name = None;
            s.my_peer_id = None;
            s.my_virtual_ip = None;
            s.my_public_udp = None;
            s.tun_active = false;
            s.tun_status = "Đã ngắt kết nối".to_string();
            s.peers.clear();
            s.tx_bytes = 0;
            s.rx_bytes = 0;
        }
        self.push_log("Đã rời phòng và tắt card mạng ảo.").await;
    }

    pub async fn connect(self: &Arc<Self>, action: ConnectAction) {
        self.disconnect().await;

        let (server_addr, username) = match &action {
            ConnectAction::Create {
                server_addr,
                username,
                ..
            } => (server_addr.clone(), username.clone()),
            ConnectAction::Join {
                server_addr,
                username,
                ..
            } => (server_addr.clone(), username.clone()),
        };

        {
            let mut s = self.state.write().await;
            s.connecting = true;
            s.last_error = None;
            s.server_addr = server_addr.clone();
            s.username = username.clone();
            s.tun_status = "Đang kết nối server...".to_string();
        }
        self.emit().await;

        let mgr = self.clone();
        let handle = tokio::spawn(async move {
            if let Err(e) = mgr.run_session(action).await {
                {
                    let mut s = mgr.state.write().await;
                    s.connected = false;
                    s.connecting = false;
                    s.last_error = Some(e.clone());
                    s.tun_status = "Lỗi kết nối".to_string();
                }
                mgr.push_log(format!("Lỗi: {e}")).await;
            }
        });

        *self.active_task.write().await = Some(handle);
    }

    pub(crate) async fn register_shutdown(&self) -> tokio::sync::oneshot::Receiver<()> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        *self.shutdown_tx.write().await = Some(tx);
        rx
    }

    pub(crate) async fn set_active_tun(&self, tun: Arc<TunHandle>) {
        *self.active_tun.write().await = Some(tun);
    }

    pub(crate) async fn set_connected_state(
        &self,
        room_code: String,
        room_name: String,
        peer_id: u16,
        virtual_ip: Ipv4Addr,
        public_udp: Option<SocketAddr>,
        tun_active: bool,
        tun_status: String,
    ) {
        let mut s = self.state.write().await;
        s.connected = true;
        s.connecting = false;
        s.room_code = Some(room_code);
        s.room_name = Some(room_name);
        s.my_peer_id = Some(peer_id);
        s.my_virtual_ip = Some(virtual_ip.to_string());
        s.my_public_udp = public_udp.map(|a| a.to_string());
        s.tun_active = tun_active;
        s.tun_status = tun_status;
    }

    pub(crate) async fn update_room_name(&self, name: String) {
        let mut s = self.state.write().await;
        s.room_name = Some(name);
    }

    async fn run_session(self: &Arc<Self>, action: ConnectAction) -> Result<(), String> {
        match &action {
            ConnectAction::Create {
                mode,
                room_name,
                password,
                username,
                ..
            } if mode == "p2p_auto" => {
                return crate::p2p_mesh::run_zero_server_session(
                    self,
                    true,
                    String::new(),
                    room_name.clone(),
                    password.clone(),
                    username.clone(),
                )
                .await;
            }
            ConnectAction::Join {
                mode,
                room_code,
                password,
                username,
                ..
            } if mode == "p2p_auto" => {
                return crate::p2p_mesh::run_zero_server_session(
                    self,
                    false,
                    room_code.clone(),
                    String::new(),
                    password.clone(),
                    username.clone(),
                )
                .await;
            }
            _ => {}
        }
        let (server_addr, password) = match &action {
            ConnectAction::Create {
                server_addr,
                password,
                ..
            } => (server_addr.trim().to_string(), password.clone()),
            ConnectAction::Join {
                server_addr,
                password,
                ..
            } => (server_addr.trim().to_string(), password.clone()),
        };

        let ws_url = normalize_ws_url(&server_addr);
        let use_ws_relay = ws_url.starts_with("wss://");

        self.push_log(format!("Đang kết nối tới {ws_url}...")).await;

        let (ws_stream, _) = connect_async(&ws_url)
            .await
            .map_err(|e| format!("Không kết nối được server ({ws_url}): {e}"))?;
        let (mut ws_tx, mut ws_rx) = ws_stream.split();

        // Bind local UDP socket for P2P + Relay
        let udp = Arc::new(
            UdpSocket::bind("0.0.0.0:0")
                .await
                .map_err(|e| format!("Lỗi mở UDP socket: {e}"))?,
        );
        let local_port = udp.local_addr().map(|a| a.port()).unwrap_or(0);
        let local_udp = detect_local_ip().map(|ip| SocketAddr::new(ip, local_port));

        // Send CreateRoom or JoinRoom
        let init_msg = match &action {
            ConnectAction::Create {
                room_name,
                password,
                username,
                ..
            } => ClientControlMsg::CreateRoom {
                room_name: room_name.clone(),
                password: password.clone(),
                username: username.clone(),
                local_udp,
            },
            ConnectAction::Join {
                room_code,
                password,
                username,
                ..
            } => ClientControlMsg::JoinRoom {
                room_code: room_code.clone(),
                password: password.clone(),
                username: username.clone(),
                local_udp,
            },
        };

        ws_tx
            .send(Message::Text(serde_json::to_string(&init_msg).unwrap()))
            .await
            .map_err(|e| format!("Không gửi được yêu cầu vào phòng: {e}"))?;

        // Wait for RoomJoined or Error
        let joined = loop {
            match ws_rx.next().await {
                Some(Ok(Message::Text(t))) => {
                    let msg: ServerControlMsg =
                        serde_json::from_str(&t).map_err(|e| format!("Dữ liệu server lỗi: {e}"))?;
                    match msg {
                        ServerControlMsg::RoomJoined { .. } => break msg,
                        ServerControlMsg::Error { message } => return Err(message),
                        _ => {}
                    }
                }
                Some(Err(e)) => return Err(format!("Ngắt kết nối server: {e}")),
                None => return Err("Server đã đóng kết nối".to_string()),
                _ => {}
            }
        };

        let ServerControlMsg::RoomJoined {
            room_code,
            room_name,
            room_id,
            peer_id,
            virtual_ip,
            relay_udp_port,
            peers,
        } = joined
        else {
            unreachable!()
        };

        // Resolve relay UDP SocketAddr (optional when using cloud WSS relay like Render.com)
        let relay_host = extract_host(&server_addr);
        let relay_addr: Option<SocketAddr> = if use_ws_relay {
            None
        } else {
            lookup_host((relay_host.as_str(), relay_udp_port))
                .await
                .ok()
                .and_then(|mut it| it.find(|a| a.is_ipv4()))
        };

        // Start Wintun virtual adapter
        let (tun_handle, mut tun_rx) = start_tun(virtual_ip, DEFAULT_MTU, self.no_tun);
        let tun_active = tun_handle.active;
        let tun_status = tun_handle.status_note.clone();
        let tun = Arc::new(tun_handle);
        *self.active_tun.write().await = Some(tun.clone());

        let cipher = Arc::new(RoomCipher::from_room_secret(&room_code, &password));
        let peer_table = Arc::new(RwLock::new(HashMap::<u16, PeerRuntime>::new()));
        let ip_to_peer = Arc::new(RwLock::new(HashMap::<Ipv4Addr, u16>::new()));
        let tx_bytes = Arc::new(AtomicU64::new(0));
        let rx_bytes = Arc::new(AtomicU64::new(0));

        {
            let mut pt = peer_table.write().await;
            let mut ipm = ip_to_peer.write().await;
            for p in peers {
                ipm.insert(p.virtual_ip, p.peer_id);
                pt.insert(
                    p.peer_id,
                    PeerRuntime {
                        info: p,
                        public_udp6: None,
                        direct_addr: None,
                        peer_socket: None,
                        last_p2p_seen: None,
                        last_heard: Instant::now(),
                        ping_ms: None,
                    },
                );
            }
        }

        {
            let mut s = self.state.write().await;
            s.connected = true;
            s.connecting = false;
            s.room_code = Some(room_code.clone());
            s.room_name = Some(room_name.clone());
            s.my_peer_id = Some(peer_id);
            s.my_virtual_ip = Some(virtual_ip.to_string());
            s.tun_active = tun_active;
            s.tun_status = tun_status.clone();
        }
        self.refresh_peers_ui(&peer_table, peer_id, &tx_bytes, &rx_bytes)
            .await;
        self.push_log(format!(
            "Đã vào phòng {room_code} ({room_name}) — IP ảo: {virtual_ip} | {tun_status}"
        ))
        .await;

        // Channel for sending control JSON or binary relay frames over WebSocket
        enum WsSend {
            Text(String),
            Binary(Vec<u8>),
        }
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<WsSend>();

        if let Some(ra) = relay_addr {
            send_register(&udp, ra, room_id, peer_id).await;
        } else {
            // Cloud WSS mode (Render.com): discover Public UDP via Google STUN for optional P2P upgrade
            let udp_stun = udp.clone();
            let ctrl_stun = ctrl_tx.clone();
            let mgr_stun = self.clone();
            tokio::spawn(async move {
                if let Some(res) = crate::stun::discover_public_udp(&udp_stun).await {
                    {
                        let mut s = mgr_stun.state.write().await;
                        s.my_public_udp = Some(res.public_addr.to_string());
                    }
                    if let Ok(txt) = serde_json::to_string(&ClientControlMsg::UpdateEndpoint {
                        public_udp: Some(res.public_addr),
                        local_udp,
                    }) {
                        let _ = ctrl_stun.send(WsSend::Text(txt));
                    }
                }
            });
        }

        // Task 1: Outbound WebSocket writer (Control JSON + Binary Relay frames)
        let ws_writer = tokio::spawn(async move {
            while let Some(msg) = ctrl_rx.recv().await {
                let res = match msg {
                    WsSend::Text(txt) => ws_tx.send(Message::Text(txt)).await,
                    WsSend::Binary(bin) => ws_tx.send(Message::Binary(bin)).await,
                };
                if res.is_err() {
                    break;
                }
            }
        });

        // Task 2: TUN reader -> encrypt -> P2P UDP or Relay (UDP / Binary WS)
        let udp_tun = udp.clone();
        let ctrl_tun = ctrl_tx.clone();
        let pt_tun = peer_table.clone();
        let ipm_tun = ip_to_peer.clone();
        let cipher_tun = cipher.clone();
        let tx_counter = tx_bytes.clone();
        let tun_task = tokio::spawn(async move {
            while let Some(pkt) = tun_rx.recv().await {
                let Some(dst_ip) = ipv4_dst(&pkt) else {
                    continue;
                };
                if dst_ip == virtual_ip {
                    continue;
                }

                if is_lan_broadcast_or_multicast(dst_ip) {
                    if let Some(encrypted) = cipher_tun.encrypt(&pkt) {
                        let pt = pt_tun.read().await;
                        let mut need_relay = false;
                        for (&pid, pr) in pt.iter() {
                            if pid == peer_id {
                                continue;
                            }
                            if pr.is_p2p_alive() {
                                if let Some(addr) = pr.direct_addr {
                                    let frame = build_udp_packet(
                                        UdpHeader {
                                            pkt_type: PacketType::Broadcast,
                                            flags: 0,
                                            room_id,
                                            sender_id: peer_id,
                                            target_id: pid,
                                        },
                                        &encrypted,
                                    );
                                    tx_counter.fetch_add(frame.len() as u64, Ordering::Relaxed);
                                    let _ = udp_tun.send_to(&frame, addr).await;
                                }
                            } else {
                                need_relay = true;
                            }
                        }
                        if need_relay {
                            let frame = build_udp_packet(
                                UdpHeader {
                                    pkt_type: PacketType::Broadcast,
                                    flags: 0,
                                    room_id,
                                    sender_id: peer_id,
                                    target_id: 0,
                                },
                                &encrypted,
                            );
                            tx_counter.fetch_add(frame.len() as u64, Ordering::Relaxed);
                            if let Some(ra) = relay_addr {
                                let _ = udp_tun.send_to(&frame, ra).await;
                            } else {
                                let _ = ctrl_tun.send(WsSend::Binary(frame));
                            }
                        }
                    }
                } else {
                    let target_pid = { ipm_tun.read().await.get(&dst_ip).copied() };
                    if let Some(target_pid) = target_pid {
                        if target_pid == peer_id {
                            continue;
                        }
                        if let Some(encrypted) = cipher_tun.encrypt(&pkt) {
                            let frame = build_udp_packet(
                                UdpHeader {
                                    pkt_type: PacketType::Data,
                                    flags: 0,
                                    room_id,
                                    sender_id: peer_id,
                                    target_id: target_pid,
                                },
                                &encrypted,
                            );
                            let direct_p2p = {
                                let pt = pt_tun.read().await;
                                pt.get(&target_pid)
                                    .and_then(|pr| if pr.is_p2p_alive() { pr.direct_addr } else { None })
                            };
                            tx_counter.fetch_add(frame.len() as u64, Ordering::Relaxed);
                            if let Some(addr) = direct_p2p {
                                let _ = udp_tun.send_to(&frame, addr).await;
                            } else if let Some(ra) = relay_addr {
                                let _ = udp_tun.send_to(&frame, ra).await;
                            } else {
                                let _ = ctrl_tun.send(WsSend::Binary(frame));
                            }
                        }
                    }
                }
            }
        });

        // Task 3: UDP receiver (STUN ack, Punch/PunchAck, Ping/Pong, Data/Broadcast -> TUN)
        let udp_rx = udp.clone();
        let pt_rx = peer_table.clone();
        let cipher_rx = cipher.clone();
        let tun_rx_handle = tun.clone();
        let ctrl_tx_rx = ctrl_tx.clone();
        let mgr_rx = self.clone();
        let rx_counter = rx_bytes.clone();
        let udp_recv_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            let mut reported_public: Option<SocketAddr> = None;

            loop {
                let (len, src) = match udp_rx.recv_from(&mut buf).await {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("Client UDP recv error: {e}");
                        continue;
                    }
                };
                let raw = &buf[..len];
                let Some((hdr, payload)) = UdpHeader::decode(raw) else {
                    continue;
                };
                if hdr.room_id != room_id {
                    continue;
                }
                let is_relay_src = relay_addr == Some(src);

                match hdr.pkt_type {
                    PacketType::RegisterAck => {
                        if let Ok(addr_str) = std::str::from_utf8(payload) {
                            if let Ok(pub_addr) = addr_str.parse::<SocketAddr>() {
                                if reported_public != Some(pub_addr) {
                                    reported_public = Some(pub_addr);
                                    {
                                        let mut s = mgr_rx.state.write().await;
                                        s.my_public_udp = Some(pub_addr.to_string());
                                    }
                                    if let Ok(txt) = serde_json::to_string(&ClientControlMsg::UpdateEndpoint {
                                        public_udp: Some(pub_addr),
                                        local_udp,
                                    }) {
                                        let _ = ctrl_tx_rx.send(WsSend::Text(txt));
                                    }
                                    mgr_rx
                                        .push_log(format!("STUN phát hiện Public UDP: {pub_addr}"))
                                        .await;
                                }
                            }
                        }
                    }

                    PacketType::Punch => {
                        let ack = build_udp_packet(
                            UdpHeader {
                                pkt_type: PacketType::PunchAck,
                                flags: 0,
                                room_id,
                                sender_id: peer_id,
                                target_id: hdr.sender_id,
                            },
                            &[],
                        );
                        let _ = udp_rx.send_to(&ack, src).await;
                        if !is_relay_src {
                            let mut pt = pt_rx.write().await;
                            if let Some(pr) = pt.get_mut(&hdr.sender_id) {
                                pr.direct_addr = Some(src);
                                pr.last_p2p_seen = Some(Instant::now());
                            }
                        }
                    }

                    PacketType::PunchAck => {
                        if !is_relay_src {
                            let mut pt = pt_rx.write().await;
                            if let Some(pr) = pt.get_mut(&hdr.sender_id) {
                                let newly_direct = !pr.is_p2p_alive();
                                pr.direct_addr = Some(src);
                                pr.last_p2p_seen = Some(Instant::now());
                                if newly_direct {
                                    let name = pr.info.username.clone();
                                    drop(pt);
                                    mgr_rx
                                        .push_log(format!("⚡ Đã nối thẳng P2P với {name} ({src})!"))
                                        .await;
                                }
                            }
                        }
                    }

                    PacketType::Ping => {
                        let pong = build_udp_packet(
                            UdpHeader {
                                pkt_type: PacketType::Pong,
                                flags: 0,
                                room_id,
                                sender_id: peer_id,
                                target_id: hdr.sender_id,
                            },
                            payload,
                        );
                        let _ = udp_rx.send_to(&pong, src).await;
                        if !is_relay_src {
                            let mut pt = pt_rx.write().await;
                            if let Some(pr) = pt.get_mut(&hdr.sender_id) {
                                pr.direct_addr = Some(src);
                                pr.last_p2p_seen = Some(Instant::now());
                            }
                        }
                    }

                    PacketType::Pong => {
                        if payload.len() == 8 {
                            let sent_ms = u64::from_be_bytes(payload.try_into().unwrap());
                            let rtt = now_ms().saturating_sub(sent_ms);
                            let mut pt = pt_rx.write().await;
                            if let Some(pr) = pt.get_mut(&hdr.sender_id) {
                                pr.ping_ms = Some(rtt);
                                if !is_relay_src {
                                    pr.direct_addr = Some(src);
                                    pr.last_p2p_seen = Some(Instant::now());
                                }
                            }
                        }
                    }

                    PacketType::Data | PacketType::Broadcast => {
                        rx_counter.fetch_add(len as u64, Ordering::Relaxed);
                        if !is_relay_src {
                            let mut pt = pt_rx.write().await;
                            if let Some(pr) = pt.get_mut(&hdr.sender_id) {
                                pr.direct_addr = Some(src);
                                pr.last_p2p_seen = Some(Instant::now());
                            }
                        }
                        if let Some(plaintext) = cipher_rx.decrypt(payload) {
                            tun_rx_handle.write_packet(&plaintext);
                        }
                    }

                    _ => {}
                }
            }
        });

        // Task 4: Periodic P2P hole-puncher, latency pinger, STUN keepalive, and UI refresh
        let udp_hb = udp.clone();
        let ctrl_hb = ctrl_tx.clone();
        let pt_hb = peer_table.clone();
        let mgr_hb = self.clone();
        let tx_hb = tx_bytes.clone();
        let rx_hb = rx_bytes.clone();
        let heartbeat_task = tokio::spawn(async move {
            let mut tick_count: u64 = 0;
            let mut interval = tokio::time::interval(Duration::from_secs(2));
            loop {
                interval.tick().await;
                tick_count += 1;

                if tick_count % 5 == 0 {
                    if let Some(ra) = relay_addr {
                        send_register(&udp_hb, ra, room_id, peer_id).await;
                    }
                }

                let peers_snapshot: Vec<(u16, Option<SocketAddr>, Option<SocketAddr>, Option<SocketAddr>, bool)> = {
                    let pt = pt_hb.read().await;
                    pt.iter()
                        .filter(|(&pid, _)| pid != peer_id)
                        .map(|(&pid, pr)| {
                            (
                                pid,
                                pr.direct_addr,
                                pr.info.local_udp,
                                pr.info.public_udp,
                                pr.is_p2p_alive(),
                            )
                        })
                        .collect()
                };

                let ts = now_ms().to_be_bytes();
                for (pid, direct, local, public, p2p_alive) in peers_snapshot {
                    if !p2p_alive {
                        let punch = build_udp_packet(
                            UdpHeader {
                                pkt_type: PacketType::Punch,
                                flags: 0,
                                room_id,
                                sender_id: peer_id,
                                target_id: pid,
                            },
                            &[],
                        );
                        if let Some(l) = local {
                            let _ = udp_hb.send_to(&punch, l).await;
                        }
                        if let Some(p) = public {
                            let _ = udp_hb.send_to(&punch, p).await;
                        }
                    }

                    let ping_pkt = build_udp_packet(
                        UdpHeader {
                            pkt_type: PacketType::Ping,
                            flags: 0,
                            room_id,
                            sender_id: peer_id,
                            target_id: pid,
                        },
                        &ts,
                    );
                    if p2p_alive {
                        if let Some(dst) = direct {
                            let _ = udp_hb.send_to(&ping_pkt, dst).await;
                        }
                    } else if let Some(ra) = relay_addr {
                        let _ = udp_hb.send_to(&ping_pkt, ra).await;
                    } else {
                        let _ = ctrl_hb.send(WsSend::Binary(ping_pkt));
                    }
                }

                mgr_hb
                    .refresh_peers_ui(&pt_hb, peer_id, &tx_hb, &rx_hb)
                    .await;
            }
        });

        // Main loop: read signaling JSON & binary WebSocket relay frames from server
        while let Some(msg) = ws_rx.next().await {
            match msg {
                Ok(Message::Binary(raw)) => {
                    if let Some((hdr, payload)) = UdpHeader::decode(&raw) {
                        if hdr.room_id == room_id && hdr.sender_id != peer_id {
                            match hdr.pkt_type {
                                PacketType::Ping => {
                                    let pong = build_udp_packet(
                                        UdpHeader {
                                            pkt_type: PacketType::Pong,
                                            flags: 0,
                                            room_id,
                                            sender_id: peer_id,
                                            target_id: hdr.sender_id,
                                        },
                                        payload,
                                    );
                                    let _ = ctrl_tx.send(WsSend::Binary(pong));
                                }
                                PacketType::Pong => {
                                    if payload.len() == 8 {
                                        let sent_ms = u64::from_be_bytes(payload.try_into().unwrap());
                                        let rtt = now_ms().saturating_sub(sent_ms);
                                        let mut pt = peer_table.write().await;
                                        if let Some(pr) = pt.get_mut(&hdr.sender_id) {
                                            if !pr.is_p2p_alive() {
                                                pr.ping_ms = Some(rtt);
                                            }
                                        }
                                    }
                                }
                                PacketType::Data | PacketType::Broadcast => {
                                    rx_bytes.fetch_add(raw.len() as u64, Ordering::Relaxed);
                                    if let Some(plaintext) = cipher.decrypt(payload) {
                                        tun.write_packet(&plaintext);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                Ok(Message::Text(txt)) => {
                    if let Ok(ctrl) = serde_json::from_str::<ServerControlMsg>(&txt) {
                        match ctrl {
                            ServerControlMsg::PeerJoined { peer } => {
                                let name = peer.username.clone();
                                let vip = peer.virtual_ip;
                                ip_to_peer.write().await.insert(vip, peer.peer_id);
                                peer_table.write().await.insert(
                                    peer.peer_id,
                                    PeerRuntime {
                                        info: peer,
                                        public_udp6: None,
                                        direct_addr: None,
                                        peer_socket: None,
                                        last_p2p_seen: None,
                                        last_heard: Instant::now(),
                                        ping_ms: None,
                                    },
                                );
                                self.refresh_peers_ui(&peer_table, peer_id, &tx_bytes, &rx_bytes)
                                    .await;
                                self.push_log(format!("{name} đã vào phòng ({vip})")).await;
                            }
                            ServerControlMsg::PeerUpdated { peer } => {
                                let mut pt = peer_table.write().await;
                                if let Some(pr) = pt.get_mut(&peer.peer_id) {
                                    pr.info = peer.clone();
                                }
                                drop(pt);
                                // Immediately fire a hole-punch probe
                                let punch = build_udp_packet(
                                    UdpHeader {
                                        pkt_type: PacketType::Punch,
                                        flags: 0,
                                        room_id,
                                        sender_id: peer_id,
                                        target_id: peer.peer_id,
                                    },
                                    &[],
                                );
                                if let Some(l) = peer.local_udp {
                                    let _ = udp.send_to(&punch, l).await;
                                }
                                if let Some(p) = peer.public_udp {
                                    let _ = udp.send_to(&punch, p).await;
                                }
                            }
                            ServerControlMsg::PeerLeft { peer_id: left_id } => {
                                let removed = peer_table.write().await.remove(&left_id);
                                if let Some(r) = removed {
                                    ip_to_peer.write().await.remove(&r.info.virtual_ip);
                                    self.push_log(format!("{} đã rời phòng", r.info.username))
                                        .await;
                                }
                                self.refresh_peers_ui(&peer_table, peer_id, &tx_bytes, &rx_bytes)
                                    .await;
                            }
                            ServerControlMsg::Error { message } => {
                                self.push_log(format!("Server báo lỗi: {message}")).await;
                            }
                            _ => {}
                        }
                    }
                }
                Ok(Message::Close(_)) | Err(_) => break,
                _ => {}
            }
        }

        ws_writer.abort();
        tun_task.abort();
        udp_recv_task.abort();
        heartbeat_task.abort();
        tun.shutdown();

        Err("Mất kết nối tới server điều phối".to_string())
    }

    pub(crate) async fn refresh_peers_ui(
        &self,
        peer_table: &Arc<RwLock<HashMap<u16, PeerRuntime>>>,
        my_peer_id: u16,
        tx_bytes: &Arc<AtomicU64>,
        rx_bytes: &Arc<AtomicU64>,
    ) {
        let mut list: Vec<PeerUiState> = {
            let pt = peer_table.read().await;
            pt.values()
                .map(|pr| {
                    let mode = if pr.info.peer_id == my_peer_id {
                        "Self".to_string()
                    } else if pr.is_p2p_alive() {
                        "P2P".to_string()
                    } else if pr.ping_ms.is_some() {
                        "Relay".to_string()
                    } else {
                        "Connecting".to_string()
                    };
                    PeerUiState {
                        peer_id: pr.info.peer_id,
                        username: pr.info.username.clone(),
                        virtual_ip: pr.info.virtual_ip.to_string(),
                        mode,
                        ping_ms: if pr.info.peer_id == my_peer_id {
                            Some(0)
                        } else {
                            pr.ping_ms
                        },
                        public_udp: pr.info.public_udp.map(|a| a.to_string()),
                    }
                })
                .collect()
        };
        list.sort_by_key(|p| p.peer_id);

        {
            let mut s = self.state.write().await;
            s.peers = list;
            s.tx_bytes = tx_bytes.load(Ordering::Relaxed);
            s.rx_bytes = rx_bytes.load(Ordering::Relaxed);
        }
        self.emit().await;
    }
}

async fn send_register(udp: &UdpSocket, relay_addr: SocketAddr, room_id: u32, peer_id: u16) {
    let pkt = build_udp_packet(
        UdpHeader {
            pkt_type: PacketType::Register,
            flags: 0,
            room_id,
            sender_id: peer_id,
            target_id: 0,
        },
        &[],
    );
    let _ = udp.send_to(&pkt, relay_addr).await;
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub(crate) fn detect_local_ip() -> Option<IpAddr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    Some(sock.local_addr().ok()?.ip())
}

fn normalize_ws_url(input: &str) -> String {
    let s = input.trim().trim_end_matches('/');
    let base = if let Some(rest) = s.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = s.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if s.starts_with("wss://") || s.starts_with("ws://") {
        s.to_string()
    } else if !s.contains(':') || s.contains(".onrender.com") {
        format!("wss://{s}")
    } else {
        format!("ws://{s}")
    };
    if base.ends_with("/ws") {
        base
    } else {
        format!("{base}/ws")
    }
}

fn extract_host(server_addr: &str) -> String {
    let stripped = server_addr
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_start_matches("ws://")
        .trim_start_matches("wss://")
        .split('/')
        .next()
        .unwrap_or("127.0.0.1");
    stripped.split(':').next().unwrap_or("127.0.0.1").to_string()
}
