//! Tier 2 Untrusted Wire Protocol Fuzzing for `tektite-runtime`:
//! - Plan 9 9P2000/9P2000.L (`NinePHeader::decode`, `NinePMessage::decode`, `NinePStat::decode_dir_entries`)
//! - `back9-mux` (`MuxFrame::decode`)
//! - L3 IPv4/UDP & RFC 6455 WebSocket (`parse_ipv4_udp`, `ws_decode_frame`)
//! - HTTP/1.1 & Plan 9 dial strings (`HttpRequest::parse`, `DialString::parse`)

use tektite_runtime::dial::DialAddr;
use tektite_runtime::mux::MuxFrame;
use tektite_runtime::net_l3::{parse_ipv4_udp, ws_decode_frame};
use tektite_runtime::plan9::{NinePHeader, NinePMessage, NinePStat};
use tektite_runtime::toolbox::HttpRequest;

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn range(&mut self, max: usize) -> usize {
        if max == 0 {
            0
        } else {
            (self.next_u64() as usize) % max
        }
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next_u64() & 0xff) as u8);
        }
        out
    }
}

#[test]
fn fuzz_plan9_mux_l3_ws_http_and_dial_wire_parsers_10k() {
    let mut rng = Rng::new(0x9099_B900_CAFE_1234);

    for i in 0..10_000usize {
        let len = rng.range(256);
        let mut buf = rng.bytes(len);

        // Inject valid-looking frame lengths/headers on half the inputs to penetrate past header checks!
        if i % 2 == 0 && buf.len() >= 12 {
            let sz = (buf.len() as u32).to_le_bytes();
            buf[0..4].copy_from_slice(&sz);
        }
        let _ = NinePHeader::decode(&buf);
        let _ = NinePMessage::decode(&buf);
        let _ = NinePStat::decode_dir_entries(&buf);

        // back9-mux frame decoder
        if i % 3 == 0 && buf.len() >= 9 {
            let plen = ((buf.len() - 9) as u32).to_be_bytes();
            buf[5..9].copy_from_slice(&plen);
        }
        let _ = MuxFrame::decode(&buf);

        // IPv4/UDP & WebSocket frame decoders
        if i % 4 == 0 && buf.len() >= 28 {
            buf[0] = 0x45; // IPv4, IHL=5
            buf[9] = 17; // UDP
            let tlen = (buf.len() as u16).to_be_bytes();
            buf[2..4].copy_from_slice(&tlen);
        }
        let _ = parse_ipv4_udp(&buf);
        let _ = ws_decode_frame(&buf);

        // HTTP/1.1 & DialString
        if i < 5_000 {
            let _ = HttpRequest::parse(&buf);
            let s = String::from_utf8_lossy(&buf);
            let _ = DialAddr::parse(&s);
        }
    }
}
