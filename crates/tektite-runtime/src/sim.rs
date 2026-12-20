#![forbid(unsafe_code)]

//! Deterministic Simulation Testing (`std::sim`) for `tektite test --dst --seed=N`.
//!
//! Replaces `Clock`, `Rand`, `Fs`, and `Net` effects with a 100% deterministic,
//! seeded virtual simulator capable of injecting clock jumps, packet drops,
//! network partitions, and partial disk writes.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaultConfig {
    /// Probability (0.0..=1.0) of dropping a virtual network packet.
    pub packet_drop_rate: f64,
    /// Probability (0.0..=1.0) of a partial disk write truncation.
    pub partial_write_rate: f64,
    /// Maximum virtual clock jump in nanoseconds on fault injection.
    pub max_clock_jump_ns: u64,
}

impl Default for FaultConfig {
    fn default() -> Self {
        Self {
            packet_drop_rate: 0.05,
            partial_write_rate: 0.02,
            max_clock_jump_ns: 5_000_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimEvent {
    pub seq: u64,
    pub time_ns: u64,
    pub kind: String,
    pub detail: String,
}

/// Deterministic seeded simulator swapping `Clock`, `Rand`, `Fs`, and `Net`.
#[derive(Debug, Clone)]
pub struct SimRuntime {
    pub seed: u64,
    rng_state: u64,
    clock_ns: u64,
    faults: FaultConfig,
    vfs: BTreeMap<String, Vec<u8>>,
    partitioned_nodes: BTreeSet<(String, String)>,
    events: Vec<SimEvent>,
}

impl SimRuntime {
    #[must_use]
    pub fn new(seed: u64, faults: FaultConfig) -> Self {
        Self {
            seed,
            rng_state: seed ^ 0x9E37_79B9_7F4A_7C15,
            clock_ns: 1_700_000_000_000_000_000,
            faults,
            vfs: BTreeMap::new(),
            partitioned_nodes: BTreeSet::new(),
            events: Vec::new(),
        }
    }

    fn record(&mut self, kind: &str, detail: impl Into<String>) {
        let seq = self.events.len() as u64;
        self.events.push(SimEvent {
            seq,
            time_ns: self.clock_ns,
            kind: kind.to_string(),
            detail: detail.into(),
        });
    }

    /// Deterministic SplitMix64 PRNG (`Rand.next_u64()`).
    pub fn next_u64(&mut self) -> u64 {
        self.rng_state = self.rng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn next_f64(&mut self) -> f64 {
        let bits = self.next_u64() >> 11;
        (bits as f64) * (1.0 / ((1u64 << 53) as f64))
    }

    pub fn now_ns(&self) -> u64 {
        self.clock_ns
    }

    pub fn sleep_ns(&mut self, delta: u64) {
        let jitter = if self.faults.max_clock_jump_ns > 0 {
            self.next_u64() % self.faults.max_clock_jump_ns
        } else {
            0
        };
        self.clock_ns = self.clock_ns.saturating_add(delta).saturating_add(jitter);
        self.record("clock.sleep", format!("+{delta}ns (jump +{jitter}ns)"));
    }

    /// Virtual `Fs.write_bytes` with deterministic partial-write fault injection.
    pub fn fs_write(&mut self, path: &str, data: &[u8]) -> Result<usize, String> {
        if self.next_f64() < self.faults.partial_write_rate && !data.is_empty() {
            let cut = ((self.next_u64() as usize) % data.len()).max(1);
            self.vfs.insert(path.to_string(), data[..cut].to_vec());
            self.record(
                "fs.partial_write",
                format!("{path}: wrote {cut}/{} bytes", data.len()),
            );
            return Err(format!("simulated partial write on `{path}` ({cut} bytes)"));
        }
        self.vfs.insert(path.to_string(), data.to_vec());
        self.record("fs.write", format!("{path}: {} bytes", data.len()));
        Ok(data.len())
    }

    /// Virtual `Fs.append_bytes` (fsynced prefix preserved; partial-write faults only tear the appended tail).
    pub fn fs_append(&mut self, path: &str, data: &[u8]) -> Result<usize, String> {
        if self.next_f64() < self.faults.partial_write_rate && !data.is_empty() {
            let cut = (self.next_u64() as usize) % data.len();
            if cut > 0 {
                self.vfs
                    .entry(path.to_string())
                    .or_default()
                    .extend_from_slice(&data[..cut]);
            }
            self.record(
                "fs.partial_append",
                format!("{path}: appended {cut}/{} bytes", data.len()),
            );
            return Err(format!(
                "simulated torn append on `{path}` ({cut}/{} bytes)",
                data.len()
            ));
        }
        self.vfs
            .entry(path.to_string())
            .or_default()
            .extend_from_slice(data);
        self.record("fs.append", format!("{path}: +{} bytes", data.len()));
        Ok(data.len())
    }

    /// Truncate a virtual file to `new_len` bytes (used during WAL crash recovery).
    pub fn fs_truncate(&mut self, path: &str, new_len: usize) {
        if let Some(buf) = self.vfs.get_mut(path) {
            buf.truncate(new_len);
            self.record("fs.truncate", format!("{path}: {new_len} bytes"));
        }
    }

    #[must_use]
    pub fn fs_read(&self, path: &str) -> Option<&[u8]> {
        self.vfs.get(path).map(Vec::as_slice)
    }

    pub fn partition(&mut self, a: &str, b: &str) {
        self.partitioned_nodes
            .insert((a.to_string(), b.to_string()));
        self.partitioned_nodes
            .insert((b.to_string(), a.to_string()));
        self.record("net.partition", format!("{a} <-> {b}"));
    }

    pub fn heal_partition(&mut self, a: &str, b: &str) {
        self.partitioned_nodes
            .remove(&(a.to_string(), b.to_string()));
        self.partitioned_nodes
            .remove(&(b.to_string(), a.to_string()));
        self.record("net.heal", format!("{a} <-> {b}"));
    }

    /// Virtual `Net.send` with deterministic packet drop & network partition injection.
    pub fn net_send(&mut self, from: &str, to: &str, payload: &[u8]) -> Result<(), String> {
        if self
            .partitioned_nodes
            .contains(&(from.to_string(), to.to_string()))
        {
            self.record("net.drop_partition", format!("{from} -> {to}"));
            return Err(format!("network partition between `{from}` and `{to}`"));
        }
        if self.next_f64() < self.faults.packet_drop_rate {
            self.record(
                "net.drop_random",
                format!("{from} -> {to} ({} bytes)", payload.len()),
            );
            return Err("simulated packet drop".to_string());
        }
        self.record(
            "net.deliver",
            format!("{from} -> {to} ({} bytes)", payload.len()),
        );
        Ok(())
    }

    #[must_use]
    pub fn events(&self) -> &[SimEvent] {
        &self.events
    }
}

/// Result of a deterministic WAL crash-recovery simulation run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalFuzzReport {
    pub seed: u64,
    pub attempted_ops: usize,
    pub committed_ops: usize,
    pub injected_crashes: usize,
    pub recovered_live_keys: usize,
    pub truncated_torn_bytes: usize,
    pub state_matches_oracle: bool,
}

/// Deterministic crash-recovery fuzzer for framed BLAKE3-64 WAL logs.
///
/// Injects seeded partial writes (`faults.partial_write_rate`), replays the
/// surviving log prefix after each crash, truncates torn tails, and asserts
/// that the recovered KV state matches the exact committed oracle state.
#[must_use]
pub fn run_wal_crash_fuzz(seed: u64, ops: usize, faults: FaultConfig) -> WalFuzzReport {
    const MAGIC: u32 = 0x544B_574C; // "TKWL"
    let mut sim = SimRuntime::new(seed, faults);
    let mut disk: Vec<u8> = Vec::new();
    let mut oracle: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut committed_ops = 0usize;
    let mut injected_crashes = 0usize;
    let mut truncated_torn_bytes = 0usize;

    for i in 0..ops {
        sim.sleep_ns(500);
        let key = format!("k{:04}", (sim.next_u64() % 256));
        let is_delete = (i % 7) == 6;
        let val = if is_delete {
            String::new()
        } else {
            format!("v-{seed}-{i}")
        };
        let op: u8 = if is_delete { 2 } else { 1 };

        let kb = key.as_bytes();
        let vb = val.as_bytes();
        let mut hasher = blake3::Hasher::new();
        hasher.update(&[op]);
        hasher.update(&(kb.len() as u32).to_le_bytes());
        hasher.update(&(vb.len() as u32).to_le_bytes());
        hasher.update(kb);
        hasher.update(vb);
        let digest = hasher.finalize();
        let checksum = u64::from_le_bytes(digest.as_bytes()[..8].try_into().unwrap_or([0; 8]));

        let mut frame = Vec::with_capacity(24 + kb.len() + vb.len());
        frame.extend_from_slice(&MAGIC.to_le_bytes());
        frame.push(op);
        frame.extend_from_slice(&[0u8; 3]);
        frame.extend_from_slice(&(kb.len() as u32).to_le_bytes());
        frame.extend_from_slice(&(vb.len() as u32).to_le_bytes());
        frame.extend_from_slice(&checksum.to_le_bytes());
        frame.extend_from_slice(kb);
        frame.extend_from_slice(vb);

        match sim.fs_append("dst.wal", &frame) {
            Ok(_) => {
                disk.extend_from_slice(&frame);
                committed_ops += 1;
                if is_delete {
                    oracle.remove(kb);
                } else {
                    oracle.insert(kb.to_vec(), vb.to_vec());
                }
            }
            Err(_) => {
                // Simulated crash / torn append; replay surviving log prefix and truncate torn tail.
                injected_crashes += 1;
                if let Some(partial) = sim.fs_read("dst.wal") {
                    let torn = partial.to_vec();
                    let (_, valid_end) = replay_wal_bytes(&torn);
                    truncated_torn_bytes += torn.len().saturating_sub(valid_end);
                    sim.fs_truncate("dst.wal", valid_end);
                    disk = torn[..valid_end].to_vec();
                }
            }
        }
    }

    let (recovered, valid_end) = replay_wal_bytes(&disk);
    truncated_torn_bytes += disk.len().saturating_sub(valid_end);
    let state_matches_oracle = recovered == oracle;

    WalFuzzReport {
        seed,
        attempted_ops: ops,
        committed_ops,
        injected_crashes,
        recovered_live_keys: recovered.len(),
        truncated_torn_bytes,
        state_matches_oracle,
    }
}

fn replay_wal_bytes(data: &[u8]) -> (BTreeMap<Vec<u8>, Vec<u8>>, usize) {
    const MAGIC: u32 = 0x544B_574C;
    let mut map = BTreeMap::new();
    let mut pos = 0usize;
    while pos + 24 <= data.len() {
        let magic = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap_or([0; 4]));
        if magic != MAGIC {
            break;
        }
        let op = data[pos + 4];
        let klen =
            u32::from_le_bytes(data[pos + 8..pos + 12].try_into().unwrap_or([0; 4])) as usize;
        let vlen =
            u32::from_le_bytes(data[pos + 12..pos + 16].try_into().unwrap_or([0; 4])) as usize;
        let expected_ck = u64::from_le_bytes(data[pos + 16..pos + 24].try_into().unwrap_or([0; 8]));
        let end = pos + 24 + klen + vlen;
        if end > data.len() {
            break;
        }
        let kb = &data[pos + 24..pos + 24 + klen];
        let vb = &data[pos + 24 + klen..end];
        let mut hasher = blake3::Hasher::new();
        hasher.update(&[op]);
        hasher.update(&(klen as u32).to_le_bytes());
        hasher.update(&(vlen as u32).to_le_bytes());
        hasher.update(kb);
        hasher.update(vb);
        let digest = hasher.finalize();
        let actual_ck = u64::from_le_bytes(digest.as_bytes()[..8].try_into().unwrap_or([0; 8]));
        if actual_ck != expected_ck {
            break;
        }
        match op {
            1 => {
                map.insert(kb.to_vec(), vb.to_vec());
            }
            2 => {
                map.remove(kb);
            }
            _ => break,
        }
        pos = end;
    }
    (map, pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dst_same_seed_is_bit_for_bit_reproducible() {
        let run_once = |seed| {
            let mut sim = SimRuntime::new(seed, FaultConfig::default());
            for i in 0..20 {
                sim.sleep_ns(1_000);
                let _ = sim.fs_write("wal.log", format!("entry-{i}").as_bytes());
                let _ = sim.net_send("node-a", "node-b", b"ping");
            }
            sim.events().to_vec()
        };

        let run1 = run_once(42);
        let run2 = run_once(42);
        let run3 = run_once(99);
        assert_eq!(run1, run2);
        assert_ne!(run1, run3);
    }

    #[test]
    fn dst_wal_crash_fuzzer_is_deterministic_and_zero_corruption() {
        let faults = FaultConfig {
            packet_drop_rate: 0.05,
            partial_write_rate: 0.15,
            max_clock_jump_ns: 1_000_000,
        };
        let r1 = run_wal_crash_fuzz(1337, 250, faults.clone());
        let r2 = run_wal_crash_fuzz(1337, 250, faults);
        assert_eq!(r1, r2);
        assert!(r1.injected_crashes > 0);
        assert!(r1.state_matches_oracle);
        assert!(r1.recovered_live_keys > 0);
    }
}
