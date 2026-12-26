use rand::RngCore;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::{lookup_host, UdpSocket};

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_RESPONSE: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

pub const PUBLIC_STUN_SERVERS: &[&str] = &[
    "stun.l.google.com:19302",
    "stun1.l.google.com:19302",
    "stun.cloudflare.com:3478",
];

#[derive(Debug, Clone)]
pub struct StunResult {
    pub public_addr: SocketAddr,
    pub is_symmetric_nat: bool,
}

/// Builds a 20-byte RFC 5389 STUN Binding Request with a random transaction ID.
pub fn build_stun_request() -> ([u8; 20], [u8; 12]) {
    let mut tx_id = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut tx_id);
    let mut req = [0u8; 20];
    req[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    req[2..4].copy_from_slice(&0u16.to_be_bytes());
    req[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    req[8..20].copy_from_slice(&tx_id);
    (req, tx_id)
}

/// Sends a lightweight RFC 5389 STUN Binding Request on the provided `UdpSocket`
/// and checks a second STUN server to detect whether the router uses Symmetric NAT.
pub async fn discover_public_udp(socket: &UdpSocket) -> Option<StunResult> {
    let mut first_addr: Option<SocketAddr> = None;
    let mut is_symmetric = false;
    let mut recv_buf = [0u8; 512];

    for server in PUBLIC_STUN_SERVERS {
        let Ok(addrs) = lookup_host(*server).await else {
            continue;
        };
        let Some(target) = addrs.into_iter().find(|a| a.is_ipv4()) else {
            continue;
        };

        let (req, tx_id) = build_stun_request();
        if socket.send_to(&req, target).await.is_err() {
            continue;
        }

        let deadline = tokio::time::Instant::now() + Duration::from_millis(1200);
        while tokio::time::Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(remaining, socket.recv_from(&mut recv_buf)).await {
                Ok(Ok((len, _src))) => {
                    if let Some(addr) = parse_stun_response(&recv_buf[..len], Some(&tx_id)) {
                        if let Some(prev) = first_addr {
                            if prev.port() != addr.port() {
                                is_symmetric = true;
                            }
                            return Some(StunResult {
                                public_addr: prev,
                                is_symmetric_nat: is_symmetric,
                            });
                        } else {
                            first_addr = Some(addr);
                            break; // query next STUN server to detect Symmetric NAT
                        }
                    }
                }
                _ => break,
            }
        }
    }

    first_addr.map(|public_addr| StunResult {
        public_addr,
        is_symmetric_nat: false,
    })
}

/// Parses an RFC 5389 STUN Binding Response packet and extracts XOR-MAPPED-ADDRESS (or MAPPED-ADDRESS).
/// If `expected_tx_id` is None, accepts any valid Binding Response (useful for async keepalive replies).
pub fn parse_stun_response(data: &[u8], expected_tx_id: Option<&[u8; 12]>) -> Option<SocketAddr> {
    if data.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([data[0], data[1]]);
    let msg_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    let cookie = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    if msg_type != STUN_BINDING_RESPONSE || cookie != STUN_MAGIC_COOKIE {
        return None;
    }
    if let Some(tx_id) = expected_tx_id {
        if &data[8..20] != tx_id {
            return None;
        }
    }

    let end = (20 + msg_len).min(data.len());
    let mut offset = 20;
    let mut mapped_fallback: Option<SocketAddr> = None;

    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let attr_len = u16::from_be_bytes([data[offset + 2], data[offset + 3]]) as usize;
        offset += 4;
        if offset + attr_len > end {
            break;
        }
        let val = &data[offset..offset + attr_len];

        if attr_type == ATTR_XOR_MAPPED_ADDRESS && attr_len >= 8 && val[1] == 0x01 {
            // IPv4 XOR-MAPPED-ADDRESS
            let xport = u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            let xip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]) ^ STUN_MAGIC_COOKIE;
            let ip = Ipv4Addr::from(xip);
            return Some(SocketAddr::new(IpAddr::V4(ip), xport));
        } else if attr_type == ATTR_MAPPED_ADDRESS && attr_len >= 8 && val[1] == 0x01 {
            let port = u16::from_be_bytes([val[2], val[3]]);
            let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
            mapped_fallback = Some(SocketAddr::new(IpAddr::V4(ip), port));
        }

        // STUN attributes are padded to 4-byte boundaries
        let padded = (attr_len + 3) & !3;
        offset += padded;
    }

    mapped_fallback
}
