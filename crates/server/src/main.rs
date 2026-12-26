use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    response::IntoResponse,
    routing::get,
    Json, Router,
};
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use radminnew_protocol::{
    build_udp_packet, room_code_to_id, ClientControlMsg, PacketType, PeerInfo, ServerControlMsg,
    UdpHeader, SUBNET_PREFIX,
};
use rand::Rng;
use serde::Serialize;
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, RwLock},
};
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(name = "radminnew-server", about = "Signaling, STUN & UDP Relay server for RadminNew")]
struct Args {
    /// TCP address for WebSocket signaling & health API
    #[arg(long, default_value = "0.0.0.0:7331")]
    control_addr: String,

    /// UDP port for STUN endpoint discovery & fallback packet relay
    #[arg(long, default_value_t = 7332)]
    relay_port: u16,
}

#[derive(Clone)]
enum WsOut {
    Text(String),
    Binary(Vec<u8>),
}

struct ConnectedPeer {
    info: PeerInfo,
    tx: mpsc::UnboundedSender<WsOut>,
}

struct Room {
    name: String,
    id: u32,
    password: String,
    next_peer_id: u16,
    peers: HashMap<u16, ConnectedPeer>,
}

impl Room {
    fn allocate_ip(&self) -> Option<Ipv4Addr> {
        for last in 1u8..=254u8 {
            let candidate = Ipv4Addr::new(SUBNET_PREFIX[0], SUBNET_PREFIX[1], SUBNET_PREFIX[2], last);
            if !self.peers.values().any(|p| p.info.virtual_ip == candidate) {
                return Some(candidate);
            }
        }
        None
    }

    fn peer_list(&self) -> Vec<PeerInfo> {
        self.peers.values().map(|p| p.info.clone()).collect()
    }

    fn broadcast_control(&self, exclude_peer_id: u16, msg: &ServerControlMsg) {
        if let Ok(text) = serde_json::to_string(msg) {
            for (&pid, peer) in &self.peers {
                if pid != exclude_peer_id {
                    let _ = peer.tx.send(WsOut::Text(text.clone()));
                }
            }
        }
    }

    fn send_binary_to(&self, target_peer_id: u16, data: Vec<u8>) {
        if let Some(peer) = self.peers.get(&target_peer_id) {
            let _ = peer.tx.send(WsOut::Binary(data));
        }
    }

    fn broadcast_binary(&self, exclude_peer_id: u16, data: &[u8]) {
        for (&pid, peer) in &self.peers {
            if pid != exclude_peer_id {
                let _ = peer.tx.send(WsOut::Binary(data.to_vec()));
            }
        }
    }
}

struct AppState {
    relay_port: u16,
    rooms: RwLock<HashMap<String, Room>>,
    /// (room_id, peer_id) -> observed public UDP SocketAddr
    udp_map: RwLock<HashMap<(u32, u16), SocketAddr>>,
    /// room_id -> list of active peer_ids (for fast broadcast fanout)
    room_peers: RwLock<HashMap<u32, Vec<u16>>>,
}

#[derive(Serialize)]
struct HealthResp {
    status: &'static str,
    rooms: usize,
    relay_udp_port: u16,
}

fn generate_room_code() -> String {
    const CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut rng = rand::thread_rng();
    let mut code = String::from("RN-");
    for _ in 0..5 {
        let idx = rng.gen_range(0..CHARS.len());
        code.push(CHARS[idx] as char);
    }
    code
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "radminnew_server=info".into()),
        )
        .init();

    let args = Args::parse();
    let state = Arc::new(AppState {
        relay_port: args.relay_port,
        rooms: RwLock::new(HashMap::new()),
        udp_map: RwLock::new(HashMap::new()),
        room_peers: RwLock::new(HashMap::new()),
    });

    // Spawn UDP STUN + Relay server
    let udp_state = state.clone();
    let udp_addr = format!("0.0.0.0:{}", args.relay_port);
    tokio::spawn(async move {
        if let Err(e) = run_udp_relay(udp_state, &udp_addr).await {
            tracing::error!("UDP relay fatal error: {e}");
        }
    });

    let app = Router::new()
        .route("/", get(|| async { "RadminNew Relay Server OK" }))
        .route("/health", get(health_handler))
        .route("/ws", get(ws_handler))
        .with_state(state);

    // Support cloud platforms like Render.com which inject PORT env var
    let bind_addr = if let Ok(port) = std::env::var("PORT") {
        format!("0.0.0.0:{port}")
    } else {
        args.control_addr.clone()
    };

    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .expect("Failed to bind control server");

    info!(
        "RadminNew Server listening: Signaling+WSRelay ws://{}/ws | UDP STUN+Relay 0.0.0.0:{}",
        bind_addr, args.relay_port
    );

    axum::serve(listener, app).await.expect("Server error");
}

async fn health_handler(State(state): State<Arc<AppState>>) -> Json<HealthResp> {
    let rooms = state.rooms.read().await.len();
    Json(HealthResp {
        status: "ok",
        rooms,
        relay_udp_port: state.relay_port,
    })
}

async fn ws_handler(ws: WebSocketUpgrade, State(state): State<Arc<AppState>>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws(socket, state))
}

fn send_ctrl(tx: &mpsc::UnboundedSender<WsOut>, msg: &ServerControlMsg) {
    if let Ok(text) = serde_json::to_string(msg) {
        let _ = tx.send(WsOut::Text(text));
    }
}

async fn handle_ws(socket: WebSocket, state: Arc<AppState>) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<WsOut>();

    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let res = match msg {
                WsOut::Text(t) => ws_tx.send(Message::Text(t)).await,
                WsOut::Binary(b) => ws_tx.send(Message::Binary(b)).await,
            };
            if res.is_err() {
                break;
            }
        }
    });

    let mut current_room: Option<(String, u32, u16)> = None;

    while let Some(Ok(msg)) = ws_rx.next().await {
        let text = match msg {
            Message::Text(t) => t,
            Message::Binary(raw) => {
                // Fast binary WebSocket relay for cloud deployments (e.g. Render.com Singapore)
                if let Some((ref code, room_id, my_pid)) = current_room {
                    if let Some((hdr, _)) = UdpHeader::decode(&raw) {
                        if hdr.room_id == room_id && hdr.sender_id == my_pid {
                            let rooms = state.rooms.read().await;
                            if let Some(room) = rooms.get(code) {
                                match hdr.pkt_type {
                                    PacketType::Data | PacketType::Ping | PacketType::Pong => {
                                        room.send_binary_to(hdr.target_id, raw);
                                    }
                                    PacketType::Broadcast => {
                                        room.broadcast_binary(my_pid, &raw);
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
                continue;
            }
            Message::Close(_) => break,
            _ => continue,
        };

        let parsed: ClientControlMsg = match serde_json::from_str(&text) {
            Ok(m) => m,
            Err(e) => {
                send_ctrl(
                    &tx,
                    &ServerControlMsg::Error {
                        message: format!("Invalid control message: {e}"),
                    },
                );
                continue;
            }
        };

        match parsed {
            ClientControlMsg::CreateRoom {
                room_name,
                password,
                username,
                local_udp,
            } => {
                if let Some((old_code, old_rid, old_pid)) = current_room.take() {
                    leave_room(&state, &old_code, old_rid, old_pid).await;
                }

                let mut rooms = state.rooms.write().await;
                let mut code = generate_room_code();
                while rooms.contains_key(&code) {
                    code = generate_room_code();
                }
                let room_id = room_code_to_id(&code);
                let peer_id = 1u16;
                let virtual_ip = Ipv4Addr::new(SUBNET_PREFIX[0], SUBNET_PREFIX[1], SUBNET_PREFIX[2], 1);
                let peer_info = PeerInfo {
                    peer_id,
                    username: sanitize_name(&username),
                    virtual_ip,
                    public_udp: None,
                    local_udp,
                };

                let mut peers = HashMap::new();
                peers.insert(
                    peer_id,
                    ConnectedPeer {
                        info: peer_info.clone(),
                        tx: tx.clone(),
                    },
                );

                let name = if room_name.trim().is_empty() {
                    format!("{}'s Room", peer_info.username)
                } else {
                    room_name.trim().to_string()
                };

                rooms.insert(
                    code.clone(),
                    Room {
                        name: name.clone(),
                        id: room_id,
                        password,
                        next_peer_id: 2,
                        peers,
                    },
                );
                drop(rooms);

                state.room_peers.write().await.insert(room_id, vec![peer_id]);
                current_room = Some((code.clone(), room_id, peer_id));

                info!("Room created: {} ({}) by {}", code, name, peer_info.username);

                send_ctrl(
                    &tx,
                    &ServerControlMsg::RoomJoined {
                        room_code: code,
                        room_name: name,
                        room_id,
                        peer_id,
                        virtual_ip,
                        relay_udp_port: state.relay_port,
                        peers: vec![peer_info],
                    },
                );
            }

            ClientControlMsg::JoinRoom {
                room_code,
                password,
                username,
                local_udp,
            } => {
                if let Some((old_code, old_rid, old_pid)) = current_room.take() {
                    leave_room(&state, &old_code, old_rid, old_pid).await;
                }

                let code = room_code.trim().to_uppercase();
                let mut rooms = state.rooms.write().await;
                let Some(room) = rooms.get_mut(&code) else {
                    send_ctrl(
                        &tx,
                        &ServerControlMsg::Error {
                            message: format!("Không tìm thấy phòng '{code}'"),
                        },
                    );
                    continue;
                };

                if !room.password.is_empty() && room.password != password {
                    send_ctrl(
                        &tx,
                        &ServerControlMsg::Error {
                            message: "Sai mật khẩu phòng!".to_string(),
                        },
                    );
                    continue;
                }

                let Some(virtual_ip) = room.allocate_ip() else {
                    send_ctrl(
                        &tx,
                        &ServerControlMsg::Error {
                            message: "Phòng đã đầy (tối đa 254 người)!".to_string(),
                        },
                    );
                    continue;
                };

                let peer_id = room.next_peer_id;
                room.next_peer_id = room.next_peer_id.wrapping_add(1).max(1);
                let room_id = room.id;
                let room_name = room.name.clone();

                let peer_info = PeerInfo {
                    peer_id,
                    username: sanitize_name(&username),
                    virtual_ip,
                    public_udp: None,
                    local_udp,
                };

                room.peers.insert(
                    peer_id,
                    ConnectedPeer {
                        info: peer_info.clone(),
                        tx: tx.clone(),
                    },
                );

                let all_peers = room.peer_list();
                room.broadcast_control(peer_id, &ServerControlMsg::PeerJoined { peer: peer_info.clone() });
                drop(rooms);

                state
                    .room_peers
                    .write()
                    .await
                    .entry(room_id)
                    .or_default()
                    .push(peer_id);

                current_room = Some((code.clone(), room_id, peer_id));
                info!(
                    "Peer {} ({}) joined room {} as {}",
                    peer_info.username, peer_id, code, virtual_ip
                );

                send_ctrl(
                    &tx,
                    &ServerControlMsg::RoomJoined {
                        room_code: code,
                        room_name,
                        room_id,
                        peer_id,
                        virtual_ip,
                        relay_udp_port: state.relay_port,
                        peers: all_peers,
                    },
                );
            }

            ClientControlMsg::UpdateEndpoint {
                public_udp,
                local_udp,
            } => {
                if let Some((ref code, _rid, pid)) = current_room {
                    let mut rooms = state.rooms.write().await;
                    if let Some(room) = rooms.get_mut(code) {
                        let updated_info = if let Some(peer) = room.peers.get_mut(&pid) {
                            if public_udp.is_some() {
                                peer.info.public_udp = public_udp;
                            }
                            if local_udp.is_some() {
                                peer.info.local_udp = local_udp;
                            }
                            Some(peer.info.clone())
                        } else {
                            None
                        };
                        if let Some(info) = updated_info {
                            room.broadcast_control(pid, &ServerControlMsg::PeerUpdated { peer: info });
                        }
                    }
                }
            }

            ClientControlMsg::LeaveRoom => {
                if let Some((code, rid, pid)) = current_room.take() {
                    leave_room(&state, &code, rid, pid).await;
                }
            }
        }
    }

    if let Some((code, rid, pid)) = current_room.take() {
        leave_room(&state, &code, rid, pid).await;
    }

    writer.abort();
}

async fn leave_room(state: &Arc<AppState>, code: &str, room_id: u32, peer_id: u16) {
    state.udp_map.write().await.remove(&(room_id, peer_id));
    if let Some(list) = state.room_peers.write().await.get_mut(&room_id) {
        list.retain(|&id| id != peer_id);
    }

    let mut rooms = state.rooms.write().await;
    if let Some(room) = rooms.get_mut(code) {
        if let Some(removed) = room.peers.remove(&peer_id) {
            info!("Peer {} left room {}", removed.info.username, code);
            room.broadcast_control(peer_id, &ServerControlMsg::PeerLeft { peer_id });
        }
        if room.peers.is_empty() {
            rooms.remove(code);
            state.room_peers.write().await.remove(&room_id);
            info!("Room {} closed (empty)", code);
        }
    }
}

fn sanitize_name(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        "Player".to_string()
    } else {
        trimmed.chars().take(24).collect()
    }
}

async fn run_udp_relay(state: Arc<AppState>, bind_addr: &str) -> std::io::Result<()> {
    let socket = UdpSocket::bind(bind_addr).await?;
    let mut buf = vec![0u8; 65536];

    loop {
        let (len, src) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                warn!("UDP recv error: {e}");
                continue;
            }
        };

        let raw = &buf[..len];
        let Some((header, _payload)) = UdpHeader::decode(raw) else {
            continue;
        };

        match header.pkt_type {
            PacketType::Register => {
                state
                    .udp_map
                    .write()
                    .await
                    .insert((header.room_id, header.sender_id), src);

                let ack = build_udp_packet(
                    UdpHeader {
                        pkt_type: PacketType::RegisterAck,
                        flags: 0,
                        room_id: header.room_id,
                        sender_id: 0,
                        target_id: header.sender_id,
                    },
                    src.to_string().as_bytes(),
                );
                let _ = socket.send_to(&ack, src).await;
            }

            PacketType::Data | PacketType::Ping | PacketType::Pong => {
                // Keep sender's NAT mapping fresh
                let target_addr = {
                    let map = state.udp_map.read().await;
                    map.get(&(header.room_id, header.target_id)).copied()
                };
                if let Some(dst) = target_addr {
                    let _ = socket.send_to(raw, dst).await;
                }
            }

            PacketType::Broadcast => {
                let peers = {
                    state
                        .room_peers
                        .read()
                        .await
                        .get(&header.room_id)
                        .cloned()
                        .unwrap_or_default()
                };
                if !peers.is_empty() {
                    let map = state.udp_map.read().await;
                    for pid in peers {
                        if pid != header.sender_id {
                            if let Some(&dst) = map.get(&(header.room_id, pid)) {
                                let _ = socket.send_to(raw, dst).await;
                            }
                        }
                    }
                }
            }

            _ => {}
        }
    }
}
