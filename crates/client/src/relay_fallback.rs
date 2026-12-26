use rand::Rng;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};

const RELAY_BROKERS: &[&str] = &["broker.emqx.io:1883", "broker.hivemq.com:1883"];

#[derive(Clone)]
pub struct RelayHandle {
    tx: mpsc::UnboundedSender<(String, Vec<u8>)>,
    topic_prefix: String,
}

impl RelayHandle {
    pub fn send_to_peer(&self, target_peer_id: u16, frame: Vec<u8>) {
        let topic = format!("{}/p/{}", self.topic_prefix, target_peer_id);
        let _ = self.tx.send((topic, frame));
    }

    pub fn send_broadcast(&self, frame: Vec<u8>) {
        let topic = format!("{}/b", self.topic_prefix);
        let _ = self.tx.send((topic, frame));
    }
}

/// Starts an auto-reconnecting binary MQTT v3.1.1 QoS-0 relay tunnel over TCP (TCP_NODELAY)
/// as a zero-config fallback when direct P2P is blocked by strict CGNAT/Symmetric NAT.
/// All payloads are already end-to-end encrypted with ChaCha20-Poly1305 before reaching this layer.
pub fn start_relay_fallback(
    topic_hash: String,
    my_peer_id: u16,
) -> (RelayHandle, mpsc::UnboundedReceiver<Vec<u8>>) {
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<(String, Vec<u8>)>();
    let (in_tx, in_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    let topic_prefix = format!("rn2/{topic_hash}");
    let handle = RelayHandle {
        tx: out_tx,
        topic_prefix: topic_prefix.clone(),
    };

    tokio::spawn(async move {
        let mut broker_idx = 0usize;
        let my_unicast_topic = format!("{topic_prefix}/p/{my_peer_id}");
        let my_bcast_topic = format!("{topic_prefix}/b");

        loop {
            let addr = RELAY_BROKERS[broker_idx % RELAY_BROKERS.len()];
            broker_idx = broker_idx.wrapping_add(1);

            let Ok(Ok(stream)) =
                tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr)).await
            else {
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            };
            let _ = stream.set_nodelay(true);
            let (mut reader, mut writer) = stream.into_split();

            let rand_id: u32 = rand::thread_rng().gen();
            let client_id = format!("rn-{my_peer_id}-{rand_id:08x}");

            if writer.write_all(&encode_connect(&client_id)).await.is_err() {
                continue;
            }
            if !matches!(
                tokio::time::timeout(Duration::from_secs(4), read_mqtt_packet(&mut reader)).await,
                Ok(Some(_))
            ) {
                continue; // expected CONNACK within 4s
            }
            if writer
                .write_all(&encode_subscribe(1, &[&my_unicast_topic, &my_bcast_topic]))
                .await
                .is_err()
            {
                continue;
            }

            let mut ping_interval = tokio::time::interval(Duration::from_secs(20));
            ping_interval.tick().await; // skip immediate tick

            loop {
                tokio::select! {
                    Some((topic, payload)) = out_rx.recv() => {
                        let pkt = encode_publish(&topic, &payload);
                        if writer.write_all(&pkt).await.is_err() {
                            break;
                        }
                    }
                    _ = ping_interval.tick() => {
                        // MQTT PINGREQ
                        if writer.write_all(&[0xC0, 0x00]).await.is_err() {
                            break;
                        }
                    }
                    pkt = read_mqtt_packet(&mut reader) => {
                        let Some((hdr_byte, body)) = pkt else {
                            break;
                        };
                        if (hdr_byte >> 4) == 3 {
                            // PUBLISH packet
                            if let Some(payload) = decode_publish_payload(hdr_byte, &body) {
                                let _ = in_tx.send(payload);
                            }
                        }
                    }
                }
            }

            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });

    (handle, in_rx)
}

fn encode_remaining_len(mut len: usize, out: &mut Vec<u8>) {
    loop {
        let mut byte = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
}

fn encode_str(s: &str, out: &mut Vec<u8>) {
    let b = s.as_bytes();
    out.extend_from_slice(&(b.len() as u16).to_be_bytes());
    out.extend_from_slice(b);
}

fn encode_connect(client_id: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(16 + client_id.len());
    encode_str("MQTT", &mut body);
    body.push(4); // MQTT 3.1.1
    body.push(0x02); // Clean Session
    body.extend_from_slice(&60u16.to_be_bytes()); // KeepAlive 60s
    encode_str(client_id, &mut body);

    let mut pkt = Vec::with_capacity(5 + body.len());
    pkt.push(0x10); // CONNECT
    encode_remaining_len(body.len(), &mut pkt);
    pkt.extend_from_slice(&body);
    pkt
}

fn encode_subscribe(packet_id: u16, topics: &[&str]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&packet_id.to_be_bytes());
    for t in topics {
        encode_str(t, &mut body);
        body.push(0); // QoS 0
    }
    let mut pkt = Vec::with_capacity(5 + body.len());
    pkt.push(0x82); // SUBSCRIBE
    encode_remaining_len(body.len(), &mut pkt);
    pkt.extend_from_slice(&body);
    pkt
}

fn encode_publish(topic: &str, payload: &[u8]) -> Vec<u8> {
    let topic_bytes = topic.as_bytes();
    let rem_len = 2 + topic_bytes.len() + payload.len();
    let mut pkt = Vec::with_capacity(5 + rem_len);
    pkt.push(0x30); // PUBLISH QoS 0
    encode_remaining_len(rem_len, &mut pkt);
    pkt.extend_from_slice(&(topic_bytes.len() as u16).to_be_bytes());
    pkt.extend_from_slice(topic_bytes);
    pkt.extend_from_slice(payload);
    pkt
}

async fn read_mqtt_packet<R: AsyncReadExt + Unpin>(reader: &mut R) -> Option<(u8, Vec<u8>)> {
    let mut first = [0u8; 1];
    reader.read_exact(&mut first).await.ok()?;

    let mut mult: usize = 1;
    let mut rem_len: usize = 0;
    for _ in 0..4 {
        let mut b = [0u8; 1];
        reader.read_exact(&mut b).await.ok()?;
        rem_len += ((b[0] & 0x7F) as usize) * mult;
        if (b[0] & 0x80) == 0 {
            break;
        }
        mult *= 128;
    }

    if rem_len > 128 * 1024 {
        return None;
    }
    let mut body = vec![0u8; rem_len];
    if rem_len > 0 {
        reader.read_exact(&mut body).await.ok()?;
    }
    Some((first[0], body))
}

fn decode_publish_payload(hdr_byte: u8, body: &[u8]) -> Option<Vec<u8>> {
    if body.len() < 2 {
        return None;
    }
    let topic_len = u16::from_be_bytes([body[0], body[1]]) as usize;
    let qos = (hdr_byte >> 1) & 0x03;
    let offset = 2 + topic_len + if qos > 0 { 2 } else { 0 };
    if offset > body.len() {
        return None;
    }
    Some(body[offset..].to_vec())
}
