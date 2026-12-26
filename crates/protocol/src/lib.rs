use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, SocketAddr};

/// Magic bytes identifying a RadminNew UDP datagram: "RN"
pub const MAGIC: [u8; 2] = [0x52, 0x4E];
/// Fixed binary UDP header size in bytes:
/// magic (2) + pkt_type (1) + flags (1) + room_id (4) + sender_id (2) + target_id (2) = 12 bytes
pub const HEADER_LEN: usize = 12;

/// Virtual LAN subnet prefix: 10.66.0.x/24
pub const SUBNET_PREFIX: [u8; 3] = [10, 66, 0];
pub const DEFAULT_MTU: u16 = 1400;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketType {
    /// Client -> Relay UDP: register public UDP endpoint (acts as STUN)
    Register = 0x01,
    /// Relay -> Client UDP: echo observed public SocketAddr (UTF-8 string payload)
    RegisterAck = 0x02,
    /// Peer <-> Peer UDP hole-punch probe
    Punch = 0x03,
    /// Peer <-> Peer UDP hole-punch ack
    PunchAck = 0x04,
    /// Latency measurement ping (8-byte u64 timestamp_ms payload)
    Ping = 0x05,
    /// Latency measurement pong (echoes 8-byte u64 timestamp_ms)
    Pong = 0x06,
    /// Encrypted unicast IPv4 packet (12B nonce + ciphertext)
    Data = 0x10,
    /// Encrypted LAN broadcast/multicast IPv4 packet (fanned out to all peers)
    Broadcast = 0x11,
}

impl TryFrom<u8> for PacketType {
    type Error = ();
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0x01 => Ok(Self::Register),
            0x02 => Ok(Self::RegisterAck),
            0x03 => Ok(Self::Punch),
            0x04 => Ok(Self::PunchAck),
            0x05 => Ok(Self::Ping),
            0x06 => Ok(Self::Pong),
            0x10 => Ok(Self::Data),
            0x11 => Ok(Self::Broadcast),
            _ => Err(()),
        }
    }
}

/// Compact binary header for zero-overhead gaming UDP traffic.
#[derive(Debug, Clone, Copy)]
pub struct UdpHeader {
    pub pkt_type: PacketType,
    pub flags: u8,
    pub room_id: u32,
    pub sender_id: u16,
    pub target_id: u16,
}

impl UdpHeader {
    pub fn encode(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&MAGIC);
        buf.push(self.pkt_type as u8);
        buf.push(self.flags);
        buf.extend_from_slice(&self.room_id.to_be_bytes());
        buf.extend_from_slice(&self.sender_id.to_be_bytes());
        buf.extend_from_slice(&self.target_id.to_be_bytes());
    }

    pub fn decode(data: &[u8]) -> Option<(Self, &[u8])> {
        if data.len() < HEADER_LEN || data[0..2] != MAGIC {
            return None;
        }
        let pkt_type = PacketType::try_from(data[2]).ok()?;
        let flags = data[3];
        let room_id = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        let sender_id = u16::from_be_bytes([data[8], data[9]]);
        let target_id = u16::from_be_bytes([data[10], data[11]]);
        Some((
            Self {
                pkt_type,
                flags,
                room_id,
                sender_id,
                target_id,
            },
            &data[HEADER_LEN..],
        ))
    }
}

pub fn build_udp_packet(header: UdpHeader, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(HEADER_LEN + payload.len());
    header.encode(&mut buf);
    buf.extend_from_slice(payload);
    buf
}

/// Fast ChaCha20-Poly1305 cipher derived from room_code + password.
#[derive(Clone)]
pub struct RoomCipher {
    key: [u8; 32],
}

impl RoomCipher {
    pub fn from_room_secret(room_code: &str, password: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"radminnew-v1:");
        hasher.update(room_code.as_bytes());
        hasher.update(b":");
        hasher.update(password.as_bytes());
        let digest = hasher.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&digest);
        Self { key }
    }

    /// Encrypts plaintext -> [12-byte nonce || ciphertext+tag]
    pub fn encrypt(&self, plaintext: &[u8]) -> Option<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new((&self.key).into());
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = cipher.encrypt(nonce, plaintext).ok()?;
        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Some(out)
    }

    /// Decrypts [12-byte nonce || ciphertext+tag] -> plaintext
    pub fn decrypt(&self, data: &[u8]) -> Option<Vec<u8>> {
        if data.len() < 12 + 16 {
            return None;
        }
        let cipher = ChaCha20Poly1305::new((&self.key).into());
        let nonce = Nonce::from_slice(&data[..12]);
        cipher.decrypt(nonce, &data[12..]).ok()
    }
}

/// Derive a deterministic 32-bit numeric room ID from a room code string.
pub fn room_code_to_id(code: &str) -> u32 {
    let mut hasher = Sha256::new();
    hasher.update(code.to_uppercase().as_bytes());
    let digest = hasher.finalize();
    u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
}

/// Peer metadata shared over the signaling WebSocket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    pub peer_id: u16,
    pub username: String,
    pub virtual_ip: Ipv4Addr,
    pub public_udp: Option<SocketAddr>,
    pub local_udp: Option<SocketAddr>,
}

/// Messages sent from Client -> Signaling Server over WebSocket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientControlMsg {
    CreateRoom {
        room_name: String,
        password: String,
        username: String,
        local_udp: Option<SocketAddr>,
    },
    JoinRoom {
        room_code: String,
        password: String,
        username: String,
        local_udp: Option<SocketAddr>,
    },
    UpdateEndpoint {
        public_udp: Option<SocketAddr>,
        local_udp: Option<SocketAddr>,
    },
    LeaveRoom,
}

/// Messages sent from Signaling Server -> Client over WebSocket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerControlMsg {
    RoomJoined {
        room_code: String,
        room_name: String,
        room_id: u32,
        peer_id: u16,
        virtual_ip: Ipv4Addr,
        relay_udp_port: u16,
        peers: Vec<PeerInfo>,
    },
    PeerJoined {
        peer: PeerInfo,
    },
    PeerLeft {
        peer_id: u16,
    },
    PeerUpdated {
        peer: PeerInfo,
    },
    Error {
        message: String,
    },
}

/// Inspects an IPv4 packet's destination IP (bytes 16..20).
pub fn ipv4_dst(packet: &[u8]) -> Option<Ipv4Addr> {
    if packet.len() < 20 || (packet[0] >> 4) != 4 {
        return None;
    }
    Some(Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]))
}

/// Returns true if the IPv4 destination is broadcast (255.255.255.255 or subnet .255)
/// or multicast (224.0.0.0/4) — used by LAN games to advertise/discover sessions.
pub fn is_lan_broadcast_or_multicast(dst: Ipv4Addr) -> bool {
    let octets = dst.octets();
    dst.is_broadcast()
        || dst.is_multicast()
        || (octets[0] == SUBNET_PREFIX[0]
            && octets[1] == SUBNET_PREFIX[1]
            && octets[2] == SUBNET_PREFIX[2]
            && octets[3] == 255)
}
