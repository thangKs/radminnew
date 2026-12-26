use crate::engine::{detect_local_ip, now_ms, EngineManager, PeerRuntime};
use crate::relay_fallback::start_relay_fallback;
use crate::stun::{build_stun_request, discover_public_udp, parse_stun_response, PUBLIC_STUN_SERVERS};
use crate::tun::start_tun;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use futures_util::StreamExt;
use radminnew_protocol::{
    build_udp_packet, ipv4_dst, is_lan_broadcast_or_multicast, room_code_to_id, PacketType,
    PeerInfo, RoomCipher, UdpHeader, DEFAULT_MTU, SUBNET_PREFIX,
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, sync::RwLock};
use tokio_tungstenite::{connect_async, tungstenite::Message};
use tracing::warn;

const NTFY_BASE: &str = "https://ntfy.sh";
const NTFY_WS_BASE: &str = "wss://ntfy.sh";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t")]
enum MeshSignal {
    Announce {
        peer_id: u16,
        username: String,
        room_name: String,
        virtual_ip: Ipv4Addr,
        public_udp: Option<SocketAddr>,
        local_udp: Option<SocketAddr>,
        #[serde(default)]
        public_udp6: Option<SocketAddr>,
        need_reply: bool,
    },
    Bye {
        peer_id: u16,
    },
}

#[derive(Deserialize)]
struct NtfyEvent {
    event: String,
    #[serde(default)]
    message: String,
}

pub fn generate_p2p_room_code() -> String {
    const CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut rng = rand::thread_rng();
    let mut code = String::from("RN-");
    for _ in 0..5 {
        code.push(CHARS[rng.gen_range(0..CHARS.len())] as char);
    }
    code
}

fn topic_for_room(room_code: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"radminnew-ntfy-topic-v1:");
    h.update(room_code.to_uppercase().as_bytes());
    let digest = h.finalize();
    let mut hex = String::with_capacity(24);
    for b in &digest[..12] {
        hex.push_str(&format!("{b:02x}"));
    }
    format!("rnlan-{hex}")
}

fn encode_signal(cipher: &RoomCipher, sig: &MeshSignal) -> Option<String> {
    let json = serde_json::to_vec(sig).ok()?;
    let enc = cipher.encrypt(&json)?;
    Some(B64.encode(enc))
}

fn decode_signal(cipher: &RoomCipher, b64_msg: &str) -> Option<MeshSignal> {
    let raw = B64.decode(b64_msg.trim()).ok()?;
    let dec = cipher.decrypt(&raw)?;
    serde_json::from_slice(&dec).ok()
}

async fn publish_signal(http: &reqwest::Client, topic: &str, cipher: &RoomCipher, sig: &MeshSignal) {
    if let Some(body) = encode_signal(cipher, sig) {
        let url = format!("{NTFY_BASE}/{topic}");
        let _ = http.post(&url).body(body).send().await;
    }
}

pub async fn run_zero_server_session(
    mgr: &Arc<EngineManager>,
    is_host: bool,
    room_code_input: String,
    room_name_input: String,
    password: String,
    username: String,
) -> Result<(), String> {
    let room_code = if is_host && room_code_input.trim().is_empty() {
        generate_p2p_room_code()
    } else {
        room_code_input.trim().to_uppercase()
    };
    if room_code.is_empty() {
        return Err("Vui lòng nhập mã phòng!".to_string());
    }

    let room_id = room_code_to_id(&room_code);
    let my_peer_id: u16 = if is_host {
        1
    } else {
        rand::thread_rng().gen_range(2..=250)
    };
    let virtual_ip = Ipv4Addr::new(
        SUBNET_PREFIX[0],
        SUBNET_PREFIX[1],
        SUBNET_PREFIX[2],
        my_peer_id as u8,
    );
    let display_name = if username.trim().is_empty() {
        "Player".to_string()
    } else {
        username.trim().chars().take(24).collect()
    };
    let initial_room_name = if room_name_input.trim().is_empty() {
        if is_host {
            format!("Phòng của {display_name}")
        } else {
            room_code.clone()
        }
    } else {
        room_name_input.trim().to_string()
    };

    // 1. Bind BOTH IPv4 UDP socket and IPv6 UDP socket (Dual-Stack P2P bypasses IPv4 CGNAT!)
    let udp = Arc::new(
        UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| format!("Lỗi mở UDP IPv4 socket: {e}"))?,
    );
    let local_port = udp.local_addr().map(|a| a.port()).unwrap_or(0);
    let local_udp = detect_local_ip().map(|ip| SocketAddr::new(ip, local_port));

    let udp6: Option<Arc<UdpSocket>> = UdpSocket::bind("[::]:0").await.ok().map(Arc::new);
    let public_udp6: Option<SocketAddr> = if let Some(ref s6) = udp6 {
        let port6 = s6.local_addr().map(|a| a.port()).unwrap_or(0);
        detect_global_ipv6().map(|ip6| SocketAddr::new(ip6, port6))
    } else {
        None
    };

    if let Some(a6) = public_udp6 {
        mgr.push_log(format!("🌐 Phát hiện IPv6 công khai (không CGNAT): {a6}"))
            .await;
    }

    mgr.push_log("Đang dò Public UDP IPv4 qua Google STUN...").await;
    let stun_res = discover_public_udp(&udp).await;
    let public_udp = stun_res.as_ref().map(|r| r.public_addr);
    let is_symmetric_nat = stun_res.as_ref().map(|r| r.is_symmetric_nat).unwrap_or(false);
    if let Some(ref res) = stun_res {
        let nat_note = if res.is_symmetric_nat {
            "Symmetric NAT (bật Birthday-Attack P2P)"
        } else {
            "Cone NAT"
        };
        mgr.push_log(format!(
            "STUN IPv4 thành công — {} ({})",
            res.public_addr, nat_note
        ))
        .await;
    } else if public_udp6.is_none() {
        mgr.push_log("Cảnh báo: Không dò được Public IPv4/IPv6 (chỉ thử LAN nội bộ).")
            .await;
    }

    // Resolve primary STUN server address for periodic NAT keepalive
    let stun_keepalive_target: Option<SocketAddr> = tokio::net::lookup_host(PUBLIC_STUN_SERVERS[0])
        .await
        .ok()
        .and_then(|mut it| it.find(|a| a.is_ipv4()));

    // 2. Connect to encrypted public rendezvous WebSocket
    let topic = topic_for_room(&room_code);
    let ws_url = format!("{NTFY_WS_BASE}/{topic}/ws");
    mgr.push_log("Đang kết nối kênh tìm bạn P2P (Zero-Server Mesh)...").await;

    let (ws_stream, _) = connect_async(&ws_url)
        .await
        .map_err(|e| format!("Không kết nối được kênh P2P công cộng: {e}"))?;
    let (_ws_tx, mut ws_rx) = ws_stream.split();

    // 3. Start Wintun virtual adapter
    let (tun_handle, mut tun_rx) = start_tun(virtual_ip, DEFAULT_MTU, mgr.no_tun);
    let tun_active = tun_handle.active;
    let tun_status = tun_handle.status_note.clone();
    let tun = Arc::new(tun_handle);
    mgr.set_active_tun(tun.clone()).await;

    let cipher = Arc::new(RoomCipher::from_room_secret(&room_code, &password));
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    let peer_table = Arc::new(RwLock::new(HashMap::<u16, PeerRuntime>::new()));
    let ip_to_peer = Arc::new(RwLock::new(HashMap::<Ipv4Addr, u16>::new()));
    let tx_bytes = Arc::new(AtomicU64::new(0));
    let rx_bytes = Arc::new(AtomicU64::new(0));

    let mut shutdown_rx = mgr.register_shutdown().await;

    let self_info = PeerInfo {
        peer_id: my_peer_id,
        username: display_name.clone(),
        virtual_ip,
        public_udp,
        local_udp,
    };
    {
        ip_to_peer.write().await.insert(virtual_ip, my_peer_id);
        peer_table.write().await.insert(
            my_peer_id,
            PeerRuntime {
                info: self_info,
                public_udp6,
                direct_addr: local_udp,
                peer_socket: None,
                last_p2p_seen: Some(Instant::now()),
                last_heard: Instant::now(),
                ping_ms: Some(0),
            },
        );
    }

    mgr.set_connected_state(
        room_code.clone(),
        initial_room_name.clone(),
        my_peer_id,
        virtual_ip,
        public_udp,
        tun_active,
        tun_status.clone(),
    )
    .await;
    mgr.refresh_peers_ui(&peer_table, my_peer_id, &tx_bytes, &rx_bytes)
        .await;
    mgr.push_log(format!(
        "⚡ P2P Mesh sẵn sàng! Mã phòng: {room_code} | IP ảo: {virtual_ip} | {tun_status}"
    ))
    .await;

    // 4. Start zero-config encrypted Relay fallback (for strict Viettel/4G CGNAT)
    let (relay, mut relay_rx) = start_relay_fallback(topic.clone(), my_peer_id);

    // 5. Announce ourselves to all peers in the room
    let my_announce = MeshSignal::Announce {
        peer_id: my_peer_id,
        username: display_name.clone(),
        room_name: initial_room_name.clone(),
        virtual_ip,
        public_udp,
        local_udp,
        public_udp6,
        need_reply: true,
    };
    publish_signal(&http, &topic, &cipher, &my_announce).await;

    // Task A: TUN reader -> encrypt -> direct P2P UDP (IPv6/IPv4) OR automatic Relay fallback
    let udp_tun = udp.clone();
    let udp6_tun = udp6.clone();
    let relay_tun = relay.clone();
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
                        if pid == my_peer_id {
                            continue;
                        }
                        if pr.is_p2p_alive() {
                            if let Some(dst_addr) = pr.direct_addr {
                                let frame = build_udp_packet(
                                    UdpHeader {
                                        pkt_type: PacketType::Broadcast,
                                        flags: 0,
                                        room_id,
                                        sender_id: my_peer_id,
                                        target_id: pid,
                                    },
                                    &encrypted,
                                );
                                tx_counter.fetch_add(frame.len() as u64, Ordering::Relaxed);
                                if let Some(ref ps) = pr.peer_socket {
                                    let _ = ps.send_to(&frame, dst_addr).await;
                                } else {
                                    send_dual(&udp_tun, &udp6_tun, &frame, dst_addr).await;
                                }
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
                                sender_id: my_peer_id,
                                target_id: 0,
                            },
                            &encrypted,
                        );
                        tx_counter.fetch_add(frame.len() as u64, Ordering::Relaxed);
                        relay_tun.send_broadcast(frame);
                    }
                }
            } else {
                let target_pid = { ipm_tun.read().await.get(&dst_ip).copied() };
                if let Some(target_pid) = target_pid {
                    if target_pid == my_peer_id {
                        continue;
                    }
                    let direct_p2p = {
                        let pt = pt_tun.read().await;
                        pt.get(&target_pid).and_then(|pr| {
                            if pr.is_p2p_alive() {
                                pr.direct_addr.map(|a| (a, pr.peer_socket.clone()))
                            } else {
                                None
                            }
                        })
                    };
                    if let Some(encrypted) = cipher_tun.encrypt(&pkt) {
                        let frame = build_udp_packet(
                            UdpHeader {
                                pkt_type: PacketType::Data,
                                flags: 0,
                                room_id,
                                sender_id: my_peer_id,
                                target_id: target_pid,
                            },
                            &encrypted,
                        );
                        tx_counter.fetch_add(frame.len() as u64, Ordering::Relaxed);
                        if let Some((dst_addr, ps)) = direct_p2p {
                            if let Some(sock) = ps {
                                let _ = sock.send_to(&frame, dst_addr).await;
                            } else {
                                send_dual(&udp_tun, &udp6_tun, &frame, dst_addr).await;
                            }
                        } else {
                            relay_tun.send_to_peer(target_pid, frame);
                        }
                    }
                }
            }
        }
    });

    let my_public_shared = Arc::new(RwLock::new(public_udp));

    // Task B: UDP receiver (STUN keepalive, Punch, PunchAck, Ping, Pong, Data, Broadcast -> TUN)
    let udp_rx = udp.clone();
    let pt_rx = peer_table.clone();
    let cipher_rx = cipher.clone();
    let tun_rx_handle = tun.clone();
    let mgr_rx = mgr.clone();
    let rx_counter = rx_bytes.clone();
    let my_pub_rx = my_public_shared.clone();
    let udp_recv_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let (len, src) = match udp_rx.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    warn!("Mesh UDP recv error: {e}");
                    continue;
                }
            };
            let raw = &buf[..len];

            // Handle periodic STUN keepalive responses so NAT pinhole never expires
            if let Some(new_pub) = parse_stun_response(raw, None) {
                let mut cur = my_pub_rx.write().await;
                if *cur != Some(new_pub) {
                    *cur = Some(new_pub);
                }
                continue;
            }

            let Some((hdr, payload)) = UdpHeader::decode(raw) else {
                continue;
            };
            if hdr.room_id != room_id || hdr.sender_id == my_peer_id {
                continue;
            }

            match hdr.pkt_type {
                PacketType::Punch => {
                    let ack = build_udp_packet(
                        UdpHeader {
                            pkt_type: PacketType::PunchAck,
                            flags: 0,
                            room_id,
                            sender_id: my_peer_id,
                            target_id: hdr.sender_id,
                        },
                        &[],
                    );
                    let _ = udp_rx.send_to(&ack, src).await;
                    let mut pt = pt_rx.write().await;
                    if let Some(pr) = pt.get_mut(&hdr.sender_id) {
                        pr.direct_addr = Some(src);
                        pr.last_p2p_seen = Some(Instant::now());
                        pr.last_heard = Instant::now();
                    }
                }

                PacketType::PunchAck => {
                    let mut pt = pt_rx.write().await;
                    if let Some(pr) = pt.get_mut(&hdr.sender_id) {
                        let newly = !pr.is_p2p_alive();
                        pr.direct_addr = Some(src);
                        pr.last_p2p_seen = Some(Instant::now());
                        if newly {
                            let name = pr.info.username.clone();
                            drop(pt);
                            mgr_rx
                                .push_log(format!("⚡ Đã nối thẳng P2P với {name} ({src})!"))
                                .await;
                        }
                    }
                }

                PacketType::Ping => {
                    let pong = build_udp_packet(
                        UdpHeader {
                            pkt_type: PacketType::Pong,
                            flags: 0,
                            room_id,
                            sender_id: my_peer_id,
                            target_id: hdr.sender_id,
                        },
                        payload,
                    );
                    let _ = udp_rx.send_to(&pong, src).await;
                    let mut pt = pt_rx.write().await;
                    if let Some(pr) = pt.get_mut(&hdr.sender_id) {
                        pr.direct_addr = Some(src);
                        pr.last_p2p_seen = Some(Instant::now());
                        pr.last_heard = Instant::now();
                    }
                }

                PacketType::Pong => {
                    if payload.len() == 8 {
                        let sent_ms = u64::from_be_bytes(payload.try_into().unwrap());
                        let rtt = now_ms().saturating_sub(sent_ms);
                        let mut pt = pt_rx.write().await;
                        if let Some(pr) = pt.get_mut(&hdr.sender_id) {
                            pr.ping_ms = Some(rtt);
                            pr.direct_addr = Some(src);
                            pr.last_p2p_seen = Some(Instant::now());
                            pr.last_heard = Instant::now();
                        }
                    }
                }

                PacketType::Data | PacketType::Broadcast => {
                    rx_counter.fetch_add(len as u64, Ordering::Relaxed);
                    {
                        let mut pt = pt_rx.write().await;
                        if let Some(pr) = pt.get_mut(&hdr.sender_id) {
                            pr.direct_addr = Some(src);
                            pr.last_p2p_seen = Some(Instant::now());
                            pr.last_heard = Instant::now();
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

    // Task B2: IPv6 UDP receiver (Direct IPv6 P2P — completely bypasses IPv4 CGNAT!)
    let udp6_recv_task = if let Some(s6) = udp6.clone() {
        let pt_rx6 = peer_table.clone();
        let cipher_rx6 = cipher.clone();
        let tun_rx6 = tun.clone();
        let mgr_rx6 = mgr.clone();
        let rx_counter6 = rx_bytes.clone();
        Some(tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                let (len, src) = match s6.recv_from(&mut buf).await {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("Mesh UDP6 recv error: {e}");
                        continue;
                    }
                };
                let raw = &buf[..len];
                let Some((hdr, payload)) = UdpHeader::decode(raw) else {
                    continue;
                };
                if hdr.room_id != room_id || hdr.sender_id == my_peer_id {
                    continue;
                }
                match hdr.pkt_type {
                    PacketType::Punch => {
                        let ack = build_udp_packet(
                            UdpHeader {
                                pkt_type: PacketType::PunchAck,
                                flags: 0,
                                room_id,
                                sender_id: my_peer_id,
                                target_id: hdr.sender_id,
                            },
                            &[],
                        );
                        let _ = s6.send_to(&ack, src).await;
                        let mut pt = pt_rx6.write().await;
                        if let Some(pr) = pt.get_mut(&hdr.sender_id) {
                            let newly = !pr.is_p2p_alive();
                            pr.direct_addr = Some(src);
                            pr.last_p2p_seen = Some(Instant::now());
                            if newly {
                                let name = pr.info.username.clone();
                                drop(pt);
                                mgr_rx6
                                    .push_log(format!("⚡ Đã nối thẳng P2P IPv6 với {name}!"))
                                    .await;
                            }
                        }
                    }
                    PacketType::PunchAck => {
                        let mut pt = pt_rx6.write().await;
                        if let Some(pr) = pt.get_mut(&hdr.sender_id) {
                            let newly = !pr.is_p2p_alive();
                            pr.direct_addr = Some(src);
                            pr.last_p2p_seen = Some(Instant::now());
                            if newly {
                                let name = pr.info.username.clone();
                                drop(pt);
                                mgr_rx6
                                    .push_log(format!("⚡ Đã nối thẳng P2P IPv6 với {name}!"))
                                    .await;
                            }
                        }
                    }
                    PacketType::Ping => {
                        let pong = build_udp_packet(
                            UdpHeader {
                                pkt_type: PacketType::Pong,
                                flags: 0,
                                room_id,
                                sender_id: my_peer_id,
                                target_id: hdr.sender_id,
                            },
                            payload,
                        );
                        let _ = s6.send_to(&pong, src).await;
                        let mut pt = pt_rx6.write().await;
                        if let Some(pr) = pt.get_mut(&hdr.sender_id) {
                            pr.direct_addr = Some(src);
                            pr.last_p2p_seen = Some(Instant::now());
                            pr.last_heard = Instant::now();
                        }
                    }
                    PacketType::Pong => {
                        if payload.len() == 8 {
                            let sent_ms = u64::from_be_bytes(payload.try_into().unwrap());
                            let rtt = now_ms().saturating_sub(sent_ms);
                            let mut pt = pt_rx6.write().await;
                            if let Some(pr) = pt.get_mut(&hdr.sender_id) {
                                pr.ping_ms = Some(rtt);
                                pr.direct_addr = Some(src);
                                pr.last_p2p_seen = Some(Instant::now());
                            }
                        }
                    }
                    PacketType::Data | PacketType::Broadcast => {
                        rx_counter6.fetch_add(len as u64, Ordering::Relaxed);
                        {
                            let mut pt = pt_rx6.write().await;
                            if let Some(pr) = pt.get_mut(&hdr.sender_id) {
                                pr.direct_addr = Some(src);
                                pr.last_p2p_seen = Some(Instant::now());
                            }
                        }
                        if let Some(plaintext) = cipher_rx6.decrypt(payload) {
                            tun_rx6.write_packet(&plaintext);
                        }
                    }
                    _ => {}
                }
            }
        }))
    } else {
        None
    };

    // Task B3: Built-in Relay receiver (handles Ping/Pong/Data/Broadcast when P2P is blocked by CGNAT)
    let relay_in_reply = relay.clone();
    let pt_relay = peer_table.clone();
    let cipher_relay = cipher.clone();
    let tun_relay = tun.clone();
    let rx_counter_relay = rx_bytes.clone();
    let relay_recv_task = tokio::spawn(async move {
        while let Some(raw) = relay_rx.recv().await {
            let Some((hdr, payload)) = UdpHeader::decode(&raw) else {
                continue;
            };
            if hdr.room_id != room_id || hdr.sender_id == my_peer_id {
                continue;
            }
            match hdr.pkt_type {
                PacketType::Ping => {
                    let pong = build_udp_packet(
                        UdpHeader {
                            pkt_type: PacketType::Pong,
                            flags: 0,
                            room_id,
                            sender_id: my_peer_id,
                            target_id: hdr.sender_id,
                        },
                        payload,
                    );
                    relay_in_reply.send_to_peer(hdr.sender_id, pong);
                }
                PacketType::Pong => {
                    if payload.len() == 8 {
                        let sent_ms = u64::from_be_bytes(payload.try_into().unwrap());
                        let rtt = now_ms().saturating_sub(sent_ms);
                        let mut pt = pt_relay.write().await;
                        if let Some(pr) = pt.get_mut(&hdr.sender_id) {
                            pr.last_heard = Instant::now();
                            if !pr.is_p2p_alive() {
                                pr.ping_ms = Some(rtt);
                            }
                        }
                    }
                }
                PacketType::Data | PacketType::Broadcast => {
                    rx_counter_relay.fetch_add(raw.len() as u64, Ordering::Relaxed);
                    {
                        let mut pt = pt_relay.write().await;
                        if let Some(pr) = pt.get_mut(&hdr.sender_id) {
                            pr.last_heard = Instant::now();
                        }
                    }
                    if let Some(plaintext) = cipher_relay.decrypt(payload) {
                        tun_relay.write_packet(&plaintext);
                    }
                }
                _ => {}
            }
        }
    });

    // Task C: Periodic STUN keepalive, Birthday-Attack P2P hole-punching, pinger, and UI refresh
    let udp_hb = udp.clone();
    let udp6_hb = udp6.clone();
    let relay_hb = relay.clone();
    let pt_hb = peer_table.clone();
    let mgr_hb = mgr.clone();
    let tx_hb = tx_bytes.clone();
    let rx_hb = rx_bytes.clone();
    let cipher_hb_bday = cipher.clone();
    let tun_hb_bday = tun.clone();
    let http_hb = http.clone();
    let topic_hb = topic.clone();
    let cipher_hb = cipher.clone();
    let my_pub_hb = my_public_shared.clone();
    let hb_name = display_name.clone();
    let hb_room_name = initial_room_name.clone();
    let heartbeat_task = tokio::spawn(async move {
        let mut tick: u64 = 0;
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        loop {
            interval.tick().await;
            tick += 1;

            // Every 12s, send a STUN keepalive so home router never drops our NAT UDP port
            if tick % 6 == 0 {
                if let Some(stun_dst) = stun_keepalive_target {
                    let (req, _) = build_stun_request();
                    let _ = udp_hb.send_to(&req, stun_dst).await;
                }
            }

            // Auto-expire peers that haven't responded or announced in > 22 seconds
            {
                let mut pt = pt_hb.write().await;
                let stale_ids: Vec<(u16, String, Ipv4Addr)> = pt
                    .iter()
                    .filter(|(&pid, pr)| pid != my_peer_id && pr.last_heard.elapsed() > Duration::from_secs(22))
                    .map(|(&pid, pr)| (pid, pr.info.username.clone(), pr.info.virtual_ip))
                    .collect();
                for (pid, name, _vip) in stale_ids {
                    pt.remove(&pid);
                    let _ = mgr_hb.push_log(format!("{name} đã rời phòng (timeout)")).await;
                }
            }

            let peers_snap: Vec<(u16, Option<SocketAddr>, Option<Arc<UdpSocket>>, Option<SocketAddr>, Option<SocketAddr>, Option<SocketAddr>, bool)> = {
                let pt = pt_hb.read().await;
                pt.iter()
                    .filter(|(&pid, _)| pid != my_peer_id)
                    .map(|(&pid, pr)| {
                        (
                            pid,
                            pr.direct_addr,
                            pr.peer_socket.clone(),
                            pr.info.local_udp,
                            pr.info.public_udp,
                            pr.public_udp6,
                            pr.is_p2p_alive(),
                        )
                    })
                    .collect()
            };

            let mut any_connecting = false;
            let ts = now_ms().to_be_bytes();
            for (pid, direct, psock, local, public, pub6, p2p_alive) in peers_snap {
                if !p2p_alive {
                    any_connecting = true;
                    let punch = build_udp_packet(
                        UdpHeader {
                            pkt_type: PacketType::Punch,
                            flags: 0,
                            room_id,
                            sender_id: my_peer_id,
                            target_id: pid,
                        },
                        &[],
                    );
                    if let Some(a6) = pub6 {
                        send_dual(&udp_hb, &udp6_hb, &punch, a6).await;
                    }
                    if let Some(l) = local {
                        let _ = udp_hb.send_to(&punch, l).await;
                    }
                    if let Some(p) = public {
                        let _ = udp_hb.send_to(&punch, p).await;
                        // Birthday-Attack Hard-NAT traversal every 4s (max 15 rounds = 60s):
                        if tick <= 30 && tick % 2 == 0 {
                            if !is_symmetric_nat {
                                // Cone NAT side: spray 256 random ports on the Symmetric peer's public IP
                                let ports: Vec<u16> = {
                                    let mut rng = rand::thread_rng();
                                    (0..256).map(|_| rng.gen_range(1024..=65535)).collect()
                                };
                                for rport in ports {
                                    let _ = udp_hb.send_to(&punch, SocketAddr::new(p.ip(), rport)).await;
                                }
                            } else {
                                // Symmetric NAT side: open 96 ephemeral sockets & punch Cone NAT peer's stable port!
                                spawn_symmetric_birthday_round(
                                    room_id,
                                    my_peer_id,
                                    pid,
                                    p,
                                    pt_hb.clone(),
                                    cipher_hb_bday.clone(),
                                    tun_hb_bday.clone(),
                                    rx_hb.clone(),
                                    mgr_hb.clone(),
                                );
                            }
                        }
                    }
                }

                let ping_pkt = build_udp_packet(
                    UdpHeader {
                        pkt_type: PacketType::Ping,
                        flags: 0,
                        room_id,
                        sender_id: my_peer_id,
                        target_id: pid,
                    },
                    &ts,
                );
                if p2p_alive {
                    if let Some(dst) = direct {
                        if let Some(sock) = psock {
                            let _ = sock.send_to(&ping_pkt, dst).await;
                        } else {
                            send_dual(&udp_hb, &udp6_hb, &ping_pkt, dst).await;
                        }
                    }
                } else {
                    relay_hb.send_to_peer(pid, ping_pkt);
                }
            }

            // Re-announce updated endpoints every 14s while any peer is still connecting
            if any_connecting && tick % 7 == 0 {
                let cur_pub = *my_pub_hb.read().await;
                let sig = MeshSignal::Announce {
                    peer_id: my_peer_id,
                    username: hb_name.clone(),
                    room_name: hb_room_name.clone(),
                    virtual_ip,
                    public_udp: cur_pub,
                    local_udp,
                    public_udp6,
                    need_reply: false,
                };
                publish_signal(&http_hb, &topic_hb, &cipher_hb, &sig).await;
            }

            mgr_hb
                .refresh_peers_ui(&pt_hb, my_peer_id, &tx_hb, &rx_hb)
                .await;
        }
    });

    // Main loop: receive encrypted peer announcements OR clean shutdown trigger
    loop {
        let msg = tokio::select! {
            _ = &mut shutdown_rx => {
                // Cleanly broadcast Bye so all friends remove us immediately!
                publish_signal(&http, &topic, &cipher, &MeshSignal::Bye { peer_id: my_peer_id }).await;
                tun_task.abort();
                udp_recv_task.abort();
                if let Some(t6) = udp6_recv_task { t6.abort(); }
                relay_recv_task.abort();
                heartbeat_task.abort();
                tun.shutdown();
                return Ok(());
            }
            next = ws_rx.next() => {
                match next {
                    Some(m) => m,
                    None => break,
                }
            }
        };
        let text = match msg {
            Ok(Message::Text(t)) => t,
            Ok(Message::Close(_)) | Err(_) => break,
            _ => continue,
        };

        let Ok(ev) = serde_json::from_str::<NtfyEvent>(&text) else {
            continue;
        };
        if ev.event != "message" || ev.message.is_empty() {
            continue;
        }
        let Some(sig) = decode_signal(&cipher, &ev.message) else {
            continue;
        };

        match sig {
            MeshSignal::Announce {
                peer_id,
                username: peer_name,
                room_name: announced_room_name,
                virtual_ip: peer_vip,
                public_udp: peer_pub,
                local_udp: peer_loc,
                public_udp6: peer_pub6,
                need_reply,
            } => {
                if peer_id == my_peer_id {
                    continue;
                }

                // If host announced a nice room name, update our UI room title
                if peer_id == 1 && !announced_room_name.is_empty() {
                    mgr.update_room_name(announced_room_name).await;
                }

                let is_new = {
                    let mut pt = peer_table.write().await;
                    let mut ipm = ip_to_peer.write().await;

                    // Deduplicate: if same username rejoined with a new peer_id, remove old stale entry
                    let dup_ids: Vec<(u16, Ipv4Addr)> = pt
                        .iter()
                        .filter(|(&pid, pr)| {
                            pid != my_peer_id
                                && pid != peer_id
                                && pr.info.username.eq_ignore_ascii_case(&peer_name)
                        })
                        .map(|(&pid, pr)| (pid, pr.info.virtual_ip))
                        .collect();
                    for (old_pid, old_vip) in dup_ids {
                        pt.remove(&old_pid);
                        ipm.remove(&old_vip);
                    }

                    ipm.insert(peer_vip, peer_id);
                    let existed = pt.contains_key(&peer_id);
                    let info = PeerInfo {
                        peer_id,
                        username: peer_name.clone(),
                        virtual_ip: peer_vip,
                        public_udp: peer_pub,
                        local_udp: peer_loc,
                    };
                    if let Some(existing) = pt.get_mut(&peer_id) {
                        existing.info = info;
                        existing.last_heard = Instant::now();
                        if peer_pub6.is_some() {
                            existing.public_udp6 = peer_pub6;
                        }
                    } else {
                        pt.insert(
                            peer_id,
                            PeerRuntime {
                                info,
                                public_udp6: peer_pub6,
                                direct_addr: None,
                                peer_socket: None,
                                last_p2p_seen: None,
                                last_heard: Instant::now(),
                                ping_ms: None,
                            },
                        );
                    }
                    !existed
                };

                if is_new {
                    let v6_tag = if peer_pub6.is_some() { " + IPv6" } else { "" };
                    let ep_str = peer_pub
                        .map(|a| a.to_string())
                        .unwrap_or_else(|| "unknown".to_string());
                    mgr.push_log(format!(
                        "{peer_name} đã tham gia phòng ({peer_vip} | UDP: {ep_str}{v6_tag})"
                    ))
                    .await;
                }

                // Fire immediate UDP hole-punch probes on IPv6 + LAN + IPv4
                let punch = build_udp_packet(
                    UdpHeader {
                        pkt_type: PacketType::Punch,
                        flags: 0,
                        room_id,
                        sender_id: my_peer_id,
                        target_id: peer_id,
                    },
                    &[],
                );
                if let Some(a6) = peer_pub6 {
                    send_dual(&udp, &udp6, &punch, a6).await;
                }
                if let Some(l) = peer_loc {
                    let _ = udp.send_to(&punch, l).await;
                }
                if let Some(p) = peer_pub {
                    let _ = udp.send_to(&punch, p).await;
                }

                // Reply with our own Announce (using freshest STUN port + IPv6)
                if need_reply {
                    let cur_pub = *my_public_shared.read().await;
                    let reply = MeshSignal::Announce {
                        peer_id: my_peer_id,
                        username: display_name.clone(),
                        room_name: initial_room_name.clone(),
                        virtual_ip,
                        public_udp: cur_pub,
                        local_udp,
                        public_udp6,
                        need_reply: false,
                    };
                    publish_signal(&http, &topic, &cipher, &reply).await;
                }

                mgr.refresh_peers_ui(&peer_table, my_peer_id, &tx_bytes, &rx_bytes)
                    .await;
            }

            MeshSignal::Bye { peer_id } => {
                let removed = peer_table.write().await.remove(&peer_id);
                if let Some(r) = removed {
                    ip_to_peer.write().await.remove(&r.info.virtual_ip);
                    mgr.push_log(format!("{} đã rời phòng", r.info.username))
                        .await;
                }
                mgr.refresh_peers_ui(&peer_table, my_peer_id, &tx_bytes, &rx_bytes)
                    .await;
            }
        }
    }

    // Best-effort Bye on exit
    publish_signal(&http, &topic, &cipher, &MeshSignal::Bye { peer_id: my_peer_id }).await;

    tun_task.abort();
    udp_recv_task.abort();
    if let Some(t6) = udp6_recv_task {
        t6.abort();
    }
    relay_recv_task.abort();
    heartbeat_task.abort();
    tun.shutdown();

    Err("Kênh P2P tạm ngắt kết nối".to_string())
}

async fn send_dual(udp4: &UdpSocket, udp6: &Option<Arc<UdpSocket>>, data: &[u8], dst: SocketAddr) {
    if dst.is_ipv6() {
        if let Some(ref s6) = udp6 {
            let _ = s6.send_to(data, dst).await;
        }
    } else {
        let _ = udp4.send_to(data, dst).await;
    }
}

fn detect_global_ipv6() -> Option<std::net::IpAddr> {
    let sock = std::net::UdpSocket::bind("[::]:0").ok()?;
    sock.connect("[2001:4860:4860::8888]:80").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    match ip {
        std::net::IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            // Only accept global unicast IPv6 (2000::/3), ignore link-local (fe80::) & ULA (fc00::/fd00::) & Teredo (2001:0::)
            let is_teredo = seg0 == 0x2001 && v6.segments()[1] == 0x0000;
            if (seg0 & 0xe000) == 0x2000 && !is_teredo {
                Some(ip)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Birthday-Attack NAT traversal for Symmetric NAT <-> Cone NAT:
/// Opens 96 ephemeral UDP sockets, sends a Punch from each to the Cone NAT peer's public port,
/// and promotes the first socket that receives a PunchAck as the dedicated P2P link!
#[allow(clippy::too_many_arguments)]
fn spawn_symmetric_birthday_round(
    room_id: u32,
    my_peer_id: u16,
    target_peer_id: u16,
    target_public: SocketAddr,
    peer_table: Arc<RwLock<HashMap<u16, PeerRuntime>>>,
    cipher: Arc<RoomCipher>,
    tun: Arc<crate::tun::TunHandle>,
    rx_bytes: Arc<AtomicU64>,
    mgr: Arc<EngineManager>,
) {
    tokio::spawn(async move {
        let punch = build_udp_packet(
            UdpHeader {
                pkt_type: PacketType::Punch,
                flags: 0,
                room_id,
                sender_id: my_peer_id,
                target_id: target_peer_id,
            },
            &[],
        );

        let mut handles = Vec::with_capacity(96);
        for _ in 0..96 {
            let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
                continue;
            };
            let _ = sock.send_to(&punch, target_public).await;
            let sock = Arc::new(sock);
            let pt = peer_table.clone();
            let c = cipher.clone();
            let t = tun.clone();
            let rx = rx_bytes.clone();
            let m = mgr.clone();

            handles.push(tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let hit = match tokio::time::timeout(Duration::from_millis(2600), sock.recv_from(&mut buf)).await {
                    Ok(Ok((len, src))) => {
                        UdpHeader::decode(&buf[..len])
                            .filter(|(h, _)| h.room_id == room_id && h.sender_id == target_peer_id)
                            .map(|_| src)
                    }
                    _ => None,
                };

                let Some(src) = hit else {
                    return;
                };

                // Promote this winning socket as the dedicated P2P link for target_peer_id!
                let should_own = {
                    let mut guard = pt.write().await;
                    if let Some(pr) = guard.get_mut(&target_peer_id) {
                        if pr.is_p2p_alive() {
                            false
                        } else {
                            pr.direct_addr = Some(src);
                            pr.peer_socket = Some(sock.clone());
                            pr.last_p2p_seen = Some(Instant::now());
                            pr.last_heard = Instant::now();
                            true
                        }
                    } else {
                        false
                    }
                };
                if !should_own {
                    return;
                }

                let name = {
                    pt.read()
                        .await
                        .get(&target_peer_id)
                        .map(|p| p.info.username.clone())
                        .unwrap_or_else(|| format!("Peer {target_peer_id}"))
                };
                m.push_log(format!("⚡ Đã đục lỗ P2P xuyên Symmetric NAT với {name}!"))
                    .await;

                // Keep reading on this winning P2P socket while the peer stays alive
                let mut big_buf = vec![0u8; 65536];
                while let Ok(Ok((len, rsrc))) =
                    tokio::time::timeout(Duration::from_secs(20), sock.recv_from(&mut big_buf)).await
                {
                    let raw = &big_buf[..len];
                    let Some((hdr, payload)) = UdpHeader::decode(raw) else {
                        continue;
                    };
                    if hdr.room_id != room_id || hdr.sender_id != target_peer_id {
                        continue;
                    }
                    match hdr.pkt_type {
                        PacketType::Ping => {
                            let pong = build_udp_packet(
                                UdpHeader {
                                    pkt_type: PacketType::Pong,
                                    flags: 0,
                                    room_id,
                                    sender_id: my_peer_id,
                                    target_id: target_peer_id,
                                },
                                payload,
                            );
                            let _ = sock.send_to(&pong, rsrc).await;
                            if let Some(pr) = pt.write().await.get_mut(&target_peer_id) {
                                pr.last_p2p_seen = Some(Instant::now());
                                pr.last_heard = Instant::now();
                            }
                        }
                        PacketType::Pong => {
                            if payload.len() == 8 {
                                let sent_ms = u64::from_be_bytes(payload.try_into().unwrap());
                                let rtt = now_ms().saturating_sub(sent_ms);
                                if let Some(pr) = pt.write().await.get_mut(&target_peer_id) {
                                    pr.ping_ms = Some(rtt);
                                    pr.last_p2p_seen = Some(Instant::now());
                                    pr.last_heard = Instant::now();
                                }
                            }
                        }
                        PacketType::Data | PacketType::Broadcast => {
                            rx.fetch_add(len as u64, Ordering::Relaxed);
                            if let Some(pr) = pt.write().await.get_mut(&target_peer_id) {
                                pr.last_p2p_seen = Some(Instant::now());
                                pr.last_heard = Instant::now();
                            }
                            if let Some(plain) = c.decrypt(payload) {
                                t.write_packet(&plain);
                            }
                        }
                        _ => {}
                    }
                }
            }));
        }
        let _ = handles.len();
    });
}
