use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Write};

const MAGIC: u32 = 0x544B_574C;

fn csum64(op: u8, klen: u32, vlen: u32, k: &[u8], v: &[u8]) -> u64 {
    let mut h = blake3::Hasher::new();
    h.update(&[op]);
    h.update(&klen.to_le_bytes());
    h.update(&vlen.to_le_bytes());
    h.update(k);
    h.update(v);
    let out = h.finalize();
    let b = out.as_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = &args[1];
    let ops: usize = args[2].parse().expect("ops");

    {
        let mut w = BufWriter::with_capacity(256 * 1024, File::create(path).expect("create"));
        let mut hdr = [0u8; 24];
        hdr[0..4].copy_from_slice(&MAGIC.to_le_bytes());
        for i in 0..ops {
            let kid = i % (ops / 2);
            let op: u8 = if i % 10 == 9 { 2 } else { 1 };
            let k = format!("key:{kid}");
            let v = if op == 1 {
                format!("val:{}", i * 31 + 7)
            } else {
                String::new()
            };
            let cs = csum64(op, k.len() as u32, v.len() as u32, k.as_bytes(), v.as_bytes());
            hdr[4] = op;
            hdr[8..12].copy_from_slice(&(k.len() as u32).to_le_bytes());
            hdr[12..16].copy_from_slice(&(v.len() as u32).to_le_bytes());
            hdr[16..24].copy_from_slice(&cs.to_le_bytes());
            w.write_all(&hdr).unwrap();
            w.write_all(k.as_bytes()).unwrap();
            w.write_all(v.as_bytes()).unwrap();
        }
        w.flush().unwrap();
    }

    let data = std::fs::read(path).expect("read");
    let mut kv: HashMap<Vec<u8>, Vec<u8>> = HashMap::with_capacity(ops / 2);
    let mut off = 0usize;
    let mut rec = 0usize;
    while off + 24 <= data.len() {
        if u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) != MAGIC {
            break;
        }
        let op = data[off + 4];
        let kl = u32::from_le_bytes(data[off + 8..off + 12].try_into().unwrap()) as usize;
        let vl = u32::from_le_bytes(data[off + 12..off + 16].try_into().unwrap()) as usize;
        let exp = u64::from_le_bytes(data[off + 16..off + 24].try_into().unwrap());
        let end = off + 24 + kl + vl;
        if end > data.len() {
            break;
        }
        let k = &data[off + 24..off + 24 + kl];
        let v = &data[off + 24 + kl..end];
        if csum64(op, kl as u32, vl as u32, k, v) != exp {
            break;
        }
        if op == 1 {
            kv.insert(k.to_vec(), v.to_vec());
        } else {
            kv.remove(k);
        }
        rec += 1;
        off = end;
    }
    println!("{{\"frames_recovered\":{rec},\"live_keys\":{}}}", kv.len());
}
