//! Zero-dependency userspace L3 IPv4/UDP + IPv4/TCP egress forwarder (`hook`),
//! RFC 6455 WebSocket codec, and Kubernetes `$KUBECONFIG` parser + EphemeralContainer patch builder.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

/// RFC 1071 16-bit one's-complement checksum.
#[must_use]
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, rem) = data.as_chunks::<2>();
    for c in chunks {
        sum += u32::from(u16::from_be_bytes(*c));
    }
    if let Some(&b) = rem.first() {
        sum += u32::from(b) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[must_use]
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len as usize];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    pkt
}

/// Parameters for synthesizing an IPv4/TCP L3 segment.
#[derive(Debug, Clone, Copy)]
pub struct TcpSegmentSpec {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
}

/// Parsed IPv4/TCP packet fields.
#[derive(Debug, Clone, Copy)]
pub struct ParsedTcp<'a> {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub flags: u8,
    pub payload: &'a [u8],
}

/// Build an IPv4 + TCP packet (20B IPv4 + 20B TCP header + payload) for userspace L3 TCP tunneling!
#[must_use]
pub fn build_ipv4_tcp_packet(spec: TcpSegmentSpec, payload: &[u8]) -> Vec<u8> {
    let total_len = (40 + payload.len()) as u16;
    let mut pkt = vec![0u8; total_len as usize];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6; // TCP
    pkt[12..16].copy_from_slice(&spec.src_ip.octets());
    pkt[16..20].copy_from_slice(&spec.dst_ip.octets());
    let ip_csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&spec.src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&spec.dst_port.to_be_bytes());
    pkt[24..28].copy_from_slice(&spec.seq.to_be_bytes());
    pkt[28..32].copy_from_slice(&spec.ack.to_be_bytes());
    pkt[32] = 0x50; // data offset = 5 (20 bytes)
    pkt[33] = spec.flags;
    pkt[34..36].copy_from_slice(&65535u16.to_be_bytes()); // window
    pkt[40..].copy_from_slice(payload);
    pkt
}

#[must_use]
pub fn verify_ipv4_header(pkt: &[u8]) -> bool {
    pkt.len() >= 20 && (pkt[0] >> 4) == 4 && internet_checksum(&pkt[..20]) == 0
}

#[must_use]
pub fn parse_ipv4_udp(pkt: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr, u16, u16, &[u8])> {
    if !verify_ipv4_header(pkt) || pkt.len() < 28 || pkt[9] != 17 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 {
        return None;
    }
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    let udp_len = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]) as usize;
    if udp_len < 8 {
        return None;
    }
    let payload_end = ihl.checked_add(udp_len)?.min(pkt.len());
    if payload_end < ihl + 8 {
        return None;
    }
    Some((
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        &pkt[ihl + 8..payload_end],
    ))
}

#[must_use]
pub fn parse_ipv4_tcp(pkt: &[u8]) -> Option<ParsedTcp<'_>> {
    if !verify_ipv4_header(pkt) || pkt.len() < 40 || pkt[9] != 6 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 20 {
        return None;
    }
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    let data_off = ((pkt[ihl + 12] >> 4) as usize) * 4;
    let flags = pkt[ihl + 13];
    if data_off < 20 || pkt.len() < ihl + data_off {
        return None;
    }
    Some(ParsedTcp {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        flags,
        payload: &pkt[ihl + data_off..],
    })
}

/// Zero-privilege userspace UDP egress forwarder (`back9-stub --mode hook`).
pub fn forward_ipv4_udp_egress(pkt: &[u8], timeout: Duration) -> io::Result<Vec<u8>> {
    let (src_ip, dst_ip, src_port, dst_port, payload) = parse_ipv4_udp(pkt)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid IPv4/UDP packet"))?;
    let sock = UdpSocket::bind("127.0.0.1:0")?;
    sock.set_read_timeout(Some(timeout))?;
    sock.send_to(payload, SocketAddrV4::new(dst_ip, dst_port))?;
    let mut rbuf = [0u8; 4096];
    let (n, _) = sock.recv_from(&mut rbuf)?;
    Ok(build_ipv4_udp_packet(
        dst_ip,
        src_ip,
        dst_port,
        src_port,
        &rbuf[..n],
    ))
}

/// Zero-privilege userspace TCP egress forwarder (`back9-stub --mode hook`):
/// Extracts the destination `(dst_ip, dst_port)` and TCP payload from a raw IPv4/TCP L3 packet,
/// opens a normal unprivileged `TcpStream` inside the remote pod/host namespace (zero `CAP_NET_ADMIN`!),
/// writes the payload, reads the reply, and encapsulates it back into an IPv4/TCP response packet!
pub fn forward_ipv4_tcp_egress(pkt: &[u8], timeout: Duration) -> io::Result<Vec<u8>> {
    let parsed = parse_ipv4_tcp(pkt)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid IPv4/TCP packet"))?;
    let mut stream = TcpStream::connect_timeout(
        &std::net::SocketAddr::V4(SocketAddrV4::new(parsed.dst_ip, parsed.dst_port)),
        timeout,
    )?;
    stream.set_read_timeout(Some(timeout))?;
    stream.write_all(parsed.payload)?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    Ok(build_ipv4_tcp_packet(
        TcpSegmentSpec {
            src_ip: parsed.dst_ip,
            dst_ip: parsed.src_ip,
            src_port: parsed.dst_port,
            dst_port: parsed.src_port,
            seq: 1,
            ack: (parsed.payload.len() as u32).saturating_add(1),
            flags: 0x18, // PSH | ACK
        },
        &reply,
    ))
}

/// Live loopback TCP echo roundtrip exercising `build_ipv4_tcp_packet` -> `forward_ipv4_tcp_egress`!
pub fn tcp_egress_echo_roundtrip(payload: &str) -> io::Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let bg = std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf);
            let mut out = b"tcp-echo:".to_vec();
            out.extend_from_slice(&buf);
            let _ = s.write_all(&out);
            let _ = s.flush();
        }
    });
    let pkt = build_ipv4_tcp_packet(
        TcpSegmentSpec {
            src_ip: Ipv4Addr::new(10, 200, 0, 2),
            dst_ip: Ipv4Addr::LOCALHOST,
            src_port: 42000,
            dst_port: port,
            seq: 1,
            ack: 0,
            flags: 0x18,
        },
        payload.as_bytes(),
    );
    let reply_pkt = forward_ipv4_tcp_egress(&pkt, Duration::from_secs(2))?;
    let _ = bg.join();
    let parsed = parse_ipv4_tcp(&reply_pkt)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad TCP reply"))?;
    Ok(String::from_utf8_lossy(parsed.payload).into_owned())
}

/// Live loopback UDP echo roundtrip exercising `build_ipv4_udp_packet` -> `forward_ipv4_udp_egress`.
pub fn udp_egress_echo_roundtrip(payload: &str) -> io::Result<String> {
    let srv = UdpSocket::bind("127.0.0.1:0")?;
    let port = srv.local_addr()?.port();
    let bg = std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        if let Ok((n, peer)) = srv.recv_from(&mut buf) {
            let mut out = b"echo:".to_vec();
            out.extend_from_slice(&buf[..n]);
            let _ = srv.send_to(&out, peer);
        }
    });
    let pkt = build_ipv4_udp_packet(
        Ipv4Addr::new(10, 200, 0, 2),
        Ipv4Addr::LOCALHOST,
        41000,
        port,
        payload.as_bytes(),
    );
    let reply = forward_ipv4_udp_egress(&pkt, Duration::from_secs(2))?;
    let _ = bg.join();
    let (_, _, _, _, rpay) = parse_ipv4_udp(&reply)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad UDP reply"))?;
    Ok(String::from_utf8_lossy(rpay).into_owned())
}

// ---------- RFC 6455 WebSocket Frame Codec ----------

#[must_use]
pub fn ws_encode_text_frame(text: &str) -> Vec<u8> {
    let payload = text.as_bytes();
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push(0x81); // FIN | Text
    let len = payload.len();
    if len < 126 {
        out.push(len as u8);
    } else if len <= 65535 {
        out.push(126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

#[must_use]
pub fn ws_decode_text_frame(frame: &[u8]) -> Option<String> {
    if frame.len() < 2 {
        return None;
    }
    let masked = (frame[1] & 0x80) != 0;
    let len7 = (frame[1] & 0x7F) as usize;
    let (plen, mut off) = if len7 < 126 {
        (len7, 2)
    } else if len7 == 126 && frame.len() >= 4 {
        (u16::from_be_bytes([frame[2], frame[3]]) as usize, 4)
    } else if len7 == 127 && frame.len() >= 10 {
        (
            u64::from_be_bytes(frame[2..10].try_into().ok()?) as usize,
            10,
        )
    } else {
        return None;
    };
    let mask = if masked {
        if frame.len() < off + 4 {
            return None;
        }
        let m = [frame[off], frame[off + 1], frame[off + 2], frame[off + 3]];
        off += 4;
        Some(m)
    } else {
        None
    };
    let end = off.checked_add(plen)?;
    let raw = frame.get(off..end)?;
    let decoded: Vec<u8> = if let Some(m) = mask {
        raw.iter().enumerate().map(|(i, b)| b ^ m[i & 3]).collect()
    } else {
        raw.to_vec()
    };
    String::from_utf8(decoded).ok()
}

// ---------- K8s EphemeralContainer Patch & Zero-Dep `$KUBECONFIG` Parser ----------

fn json_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

#[must_use]
pub fn build_k8s_ephemeral_patch(target_container: &str, image: &str, mode: &str) -> String {
    let tc = json_escape_str(target_container);
    let img = json_escape_str(image);
    let md = json_escape_str(mode);
    format!(
        "{{\"spec\":{{\"ephemeralContainers\":[{{\"command\":[\"/back9-stub\",\"--mode\",\"{md}\"],\"image\":\"{img}\",\"name\":\"back9-{md}\",\"stdin\":true,\"targetContainerName\":\"{tc}\",\"tty\":true}}]}}}}"
    )
}

/// Extract the API server URL from `$KUBECONFIG` (or `~/.kube/config` or explicit path) with zero YAML deps.
#[must_use]
pub fn parse_kubeconfig_server(explicit_path: &str) -> String {
    let path = if !explicit_path.is_empty() {
        explicit_path.to_string()
    } else if let Ok(kc) = std::env::var("KUBECONFIG")
        && let Some(first) = kc.split(':').next()
        && !first.is_empty()
    {
        first.to_string()
    } else if let Ok(home) = std::env::var("HOME") {
        format!("{home}/.kube/config")
    } else {
        return String::new();
    };
    let Ok(text) = std::fs::read_to_string(path) else {
        return String::new();
    };
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("server:") {
            return rest.trim().trim_matches('"').trim_matches('\'').to_string();
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_tcp_and_udp_egress_and_kubeconfig_work() {
        assert_eq!(
            tcp_egress_echo_roundtrip("hello-tcp-hook").unwrap(),
            "tcp-echo:hello-tcp-hook"
        );
        assert_eq!(
            udp_egress_echo_roundtrip("hello-udp-hook").unwrap(),
            "echo:hello-udp-hook"
        );
        let kc = std::env::temp_dir().join(format!("tk_kc_{}.yaml", std::process::id()));
        std::fs::write(
            &kc,
            "clusters:\n- cluster:\n    server: https://10.0.0.1:6443\n",
        )
        .unwrap();
        assert_eq!(
            parse_kubeconfig_server(&kc.display().to_string()),
            "https://10.0.0.1:6443"
        );
        let _ = std::fs::remove_file(&kc);
    }
}
