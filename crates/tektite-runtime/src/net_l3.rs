//! Userspace L3 IPv4/UDP packet engine (`back9-net` for `hook`), RFC 6455 WebSocket
//! frame codec, and Kubernetes Ephemeral Containers API patch builder (for `wedge`).

use crate::composite::{get_bytes_cloned, insert_bytes};
use crate::stdlib_abi::{get_str_cloned, insert_str};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::Duration;

/// Compute RFC 1071 16-bit one's-complement checksum (IPv4 header).
#[must_use]
pub fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < header.len() {
        if i != 10 {
            sum += u32::from(u16::from_be_bytes([header[i], header[i + 1]]));
        }
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build a valid IPv4 + UDP packet (`proto = 17`) with computed RFC 1071 IPv4 checksum.
#[must_use]
pub fn build_ipv4_udp(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = (20 + udp_len as usize) as u16;
    let mut pkt = vec![0u8; total_len as usize];
    pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let csum = ipv4_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[26..28].copy_from_slice(&0u16.to_be_bytes()); // UDP checksum optional in IPv4
    pkt[28..].copy_from_slice(payload);
    pkt
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIpv4Udp {
    pub src_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
    pub payload: Vec<u8>,
}

/// Parse & validate an IPv4 + UDP packet (verifies version, IHL, length, and RFC 1071 checksum).
pub fn parse_ipv4_udp(pkt: &[u8]) -> Result<ParsedIpv4Udp, String> {
    if pkt.len() < 28 {
        return Err("packet shorter than 28 bytes".to_string());
    }
    if (pkt[0] >> 4) != 4 {
        return Err("not IPv4".to_string());
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 {
        return Err("invalid IHL".to_string());
    }
    let hdr_csum = u16::from_be_bytes([pkt[10], pkt[11]]);
    if hdr_csum != ipv4_checksum(&pkt[0..ihl]) {
        return Err("IPv4 header checksum mismatch".to_string());
    }
    if pkt[9] != 17 {
        return Err("not UDP (proto != 17)".to_string());
    }
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    let udp_len = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]) as usize;
    if udp_len < 8 || ihl + udp_len > pkt.len() {
        return Err("truncated UDP payload".to_string());
    }
    Ok(ParsedIpv4Udp {
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        payload: pkt[ihl + 8..ihl + udp_len].to_vec(),
    })
}

/// Userspace L3 UDP egress forwarder (`hook` remote `back9-stub` engine):
/// takes a raw IPv4/UDP packet, dials the real UDP socket, receives the reply, and returns a
/// freshly checksummed IPv4/UDP reply packet addressed back to the original client IP:port!
pub fn forward_ipv4_udp_egress(raw_pkt: &[u8]) -> Result<Vec<u8>, String> {
    let req = parse_ipv4_udp(raw_pkt)?;
    let sock = UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    let target = SocketAddrV4::new(req.dst_ip, req.dst_port);
    sock.send_to(&req.payload, target)
        .map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 4096];
    let (n, _) = sock.recv_from(&mut buf).map_err(|e| e.to_string())?;
    buf.truncate(n);
    Ok(build_ipv4_udp(
        req.dst_ip,
        req.dst_port,
        req.src_ip,
        req.src_port,
        &buf,
    ))
}

// ---------- RFC 6455 WebSocket Framing Codec (for K8s exec streams) ----------

/// Encode an RFC 6455 WebSocket frame (`opcode = 1` text, `2` binary, optionally masked).
#[must_use]
pub fn ws_encode_frame(opcode: u8, payload: &[u8], mask_key: Option<[u8; 4]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + payload.len());
    out.push(0x80 | (opcode & 0x0F));
    let mask_bit = if mask_key.is_some() { 0x80 } else { 0x00 };
    if payload.len() < 126 {
        out.push(mask_bit | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if let Some(mask) = mask_key {
        out.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

/// Decode an RFC 6455 WebSocket frame, returning `(opcode, unmasked_payload)`.
pub fn ws_decode_frame(frame: &[u8]) -> Result<(u8, Vec<u8>), String> {
    if frame.len() < 2 {
        return Err("truncated ws frame".to_string());
    }
    let opcode = frame[0] & 0x0F;
    let masked = (frame[1] & 0x80) != 0;
    let mut off = 2usize;
    let len = match frame[1] & 0x7F {
        126 => {
            if frame.len() < off + 2 {
                return Err("truncated ws len16".to_string());
            }
            let l = u16::from_be_bytes([frame[off], frame[off + 1]]) as usize;
            off += 2;
            l
        }
        127 => {
            if frame.len() < off + 8 {
                return Err("truncated ws len64".to_string());
            }
            let l = u64::from_be_bytes(frame[off..off + 8].try_into().unwrap_or([0; 8])) as usize;
            off += 8;
            l
        }
        n => n as usize,
    };
    let mask = if masked {
        if frame.len() < off + 4 {
            return Err("truncated ws mask".to_string());
        }
        let m = [frame[off], frame[off + 1], frame[off + 2], frame[off + 3]];
        off += 4;
        Some(m)
    } else {
        None
    };
    if frame.len() < off + len {
        return Err("truncated ws payload".to_string());
    }
    let mut data = frame[off..off + len].to_vec();
    if let Some(m) = mask {
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= m[i & 3];
        }
    }
    Ok((opcode, data))
}

// ---------- C-ABI Intrinsics for `.tek` (`std::net_l3`) ----------

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_l3_build_udp(src_port: i64, dst_port: i64, payload_str_id: i64) -> i64 {
    let payload = get_str_cloned(payload_str_id).unwrap_or_default();
    let pkt = build_ipv4_udp(
        Ipv4Addr::new(10, 200, 0, 2),
        src_port as u16,
        Ipv4Addr::LOCALHOST,
        dst_port as u16,
        payload.as_bytes(),
    );
    insert_bytes(pkt)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_l3_verify_ipv4(bytes_id: i64) -> i64 {
    let Some(raw) = get_bytes_cloned(bytes_id) else {
        return 0;
    };
    i64::from(parse_ipv4_udp(&raw).is_ok())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_l3_udp_dst_port(bytes_id: i64) -> i64 {
    let Some(raw) = get_bytes_cloned(bytes_id) else {
        return -1;
    };
    parse_ipv4_udp(&raw).map_or(-1, |p| i64::from(p.dst_port))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_l3_udp_payload_str(bytes_id: i64) -> i64 {
    let Some(raw) = get_bytes_cloned(bytes_id) else {
        return insert_str(String::new());
    };
    match parse_ipv4_udp(&raw) {
        Ok(p) => insert_str(String::from_utf8_lossy(&p.payload).into_owned()),
        Err(_) => insert_str(String::new()),
    }
}

/// Spawn a one-shot loopback UDP echo service and execute a real L3 IPv4/UDP egress roundtrip!
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_l3_udp_echo_roundtrip(payload_str_id: i64) -> i64 {
    let payload = get_str_cloned(payload_str_id).unwrap_or_default();
    let Ok(echo) = UdpSocket::bind("127.0.0.1:0") else {
        return insert_str(String::new());
    };
    let Ok(echo_addr) = echo.local_addr() else {
        return insert_str(String::new());
    };
    let _ = echo.set_read_timeout(Some(Duration::from_secs(2)));
    crate::stdlib_abi::mark_multithreaded();
    let handle = std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        if let Ok((n, peer)) = echo.recv_from(&mut buf) {
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = echo.send_to(&reply, peer);
        }
    });

    let pkt = build_ipv4_udp(
        Ipv4Addr::new(10, 200, 0, 2),
        54321,
        Ipv4Addr::LOCALHOST,
        echo_addr.port(),
        payload.as_bytes(),
    );
    let reply = forward_ipv4_udp_egress(&pkt);
    let _ = handle.join();
    match reply.and_then(|raw| parse_ipv4_udp(&raw)) {
        Ok(parsed) => insert_str(String::from_utf8_lossy(&parsed.payload).into_owned()),
        Err(_) => insert_str(String::new()),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ws_encode_text(str_id: i64) -> i64 {
    let s = get_str_cloned(str_id).unwrap_or_default();
    let mut mask = [0u8; 4];
    let _ = crate::crypto::csprng_fill(&mut mask);
    insert_bytes(ws_encode_frame(1, s.as_bytes(), Some(mask)))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ws_decode_text(bytes_id: i64) -> i64 {
    let Some(raw) = get_bytes_cloned(bytes_id) else {
        return insert_str(String::new());
    };
    match ws_decode_frame(&raw) {
        Ok((_, data)) => insert_str(String::from_utf8_lossy(&data).into_owned()),
        Err(_) => insert_str(String::new()),
    }
}

/// Build a Kubernetes Ephemeral Containers strategic-merge JSON patch for `wedge`.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_k8s_ephemeral_patch(
    target_container_id: i64,
    image_id: i64,
    mode_id: i64,
) -> i64 {
    let target = get_str_cloned(target_container_id).unwrap_or_else(|| "app".to_string());
    let image = get_str_cloned(image_id).unwrap_or_else(|| "ghcr.io/back9/stub:0.1".to_string());
    let mode = get_str_cloned(mode_id).unwrap_or_else(|| "wedge".to_string());
    let json = serde_json::json!({
        "spec": {
            "ephemeralContainers": [{
                "name": format!("back9-{mode}"),
                "image": image,
                "targetContainerName": target,
                "command": ["/back9-stub", "--mode", mode],
                "stdin": true,
                "tty": true
            }]
        }
    });
    insert_str(json.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_udp_checksum_egress_and_websocket_roundtrip() {
        let pkt = build_ipv4_udp(
            Ipv4Addr::new(10, 200, 0, 2),
            5555,
            Ipv4Addr::LOCALHOST,
            53,
            b"dns-query",
        );
        let parsed = parse_ipv4_udp(&pkt).expect("valid ipv4+udp");
        assert_eq!(parsed.dst_port, 53);
        assert_eq!(parsed.payload, b"dns-query");

        let ws = ws_encode_frame(2, b"9p-exec-payload", Some([0xDE, 0xAD, 0xBE, 0xEF]));
        let (op, dec) = ws_decode_frame(&ws).expect("decode ws");
        assert_eq!(op, 2);
        assert_eq!(dec, b"9p-exec-payload");

        let echo = tk_rt_l3_udp_echo_roundtrip(insert_str("ping-hook".to_string()));
        assert_eq!(get_str_cloned(echo).as_deref(), Some("echo:ping-hook"));
    }
}
