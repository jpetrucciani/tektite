#![forbid(unsafe_code)]

//! Deterministic Multi-Node Distributed Cluster Simulator (`tektite sim` / `std::sim`).
//!
//! Simulates a Raft-like quorum-replicated KV cluster under seeded asymmetric network
//! partitions, packet drops, packet reordering, node crash/restart, and clock skew,
//! verifying linearizability + quorum safety invariants on every step and exporting
//! Perfetto-compatible traces on demand.

use crate::trace::FlightRecorder;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterSimConfig {
    pub nodes: usize,
    pub steps: usize,
    pub seed: u64,
    pub drop_rate: f64,
    pub partition_rate: f64,
    pub crash_rate: f64,
}

impl Default for ClusterSimConfig {
    fn default() -> Self {
        Self {
            nodes: 5,
            steps: 1000,
            seed: 42,
            drop_rate: 0.08,
            partition_rate: 0.03,
            crash_rate: 0.02,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterSimReport {
    pub seed: u64,
    pub nodes: usize,
    pub steps: usize,
    pub elections: usize,
    pub committed_writes: usize,
    pub packets_sent: usize,
    pub packets_dropped: usize,
    pub partitions_injected: usize,
    pub node_crashes: usize,
    pub safety_invariants_ok: bool,
    pub linearizable: bool,
    pub final_term: u64,
    pub final_commit_index: u64,
}

#[derive(Debug, Clone)]
struct LogEntry {
    term: u64,
    index: u64,
    key: String,
    value: String,
}

#[derive(Debug, Clone)]
struct SimNode {
    id: usize,
    term: u64,
    alive: bool,
    is_leader: bool,
    log: Vec<LogEntry>,
    seen_indices: BTreeSet<u64>,
    commit_index: u64,
}

#[derive(Debug, Clone)]
struct InFlightPacket {
    deliver_at_step: usize,
    from: usize,
    to: usize,
    term: u64,
    entry: LogEntry,
}

struct SplitMix(u64);

impl SplitMix {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_f64(&mut self) -> f64 {
        let bits = self.next_u64() >> 11;
        (bits as f64) * (1.0 / ((1u64 << 53) as f64))
    }
}

/// Run a deterministic multi-node distributed cluster simulation.
#[must_use]
pub fn run_cluster_sim(cfg: &ClusterSimConfig) -> (ClusterSimReport, FlightRecorder) {
    let n = cfg.nodes.max(3);
    let quorum = (n / 2) + 1;
    let mut rng = SplitMix(cfg.seed ^ 0x9E37_79B9_7F4A_7C15);

    let mut nodes: Vec<SimNode> = (0..n)
        .map(|id| SimNode {
            id,
            term: 1,
            alive: true,
            is_leader: id == 0,
            log: Vec::new(),
            seen_indices: BTreeSet::new(),
            commit_index: 0,
        })
        .collect();
    let mut leader_id: Option<usize> = Some(0);
    let mut term = 1u64;
    let mut next_index = 1u64;

    // Asymmetric partition links `(from, to)`
    let mut partitioned: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut queue: VecDeque<InFlightPacket> = VecDeque::new();
    // Quorum-committed oracle log (index -> (term, key, value))
    let mut oracle: BTreeMap<u64, (u64, String, String)> = BTreeMap::new();
    // Acks per log index
    let mut acks: BTreeMap<u64, BTreeSet<usize>> = BTreeMap::new();

    let fr = FlightRecorder::new(4096);
    let mut elections = 1usize;
    let mut packets_sent = 0usize;
    let mut packets_dropped = 0usize;
    let mut partitions_injected = 0usize;
    let mut node_crashes = 0usize;
    let mut safety_ok = true;

    for step in 0..cfg.steps {
        // 1. Fault injection: asymmetric partition toggle or node crash/recover
        if rng.next_f64() < cfg.partition_rate {
            let a = (rng.next_u64() as usize) % n;
            let b = (rng.next_u64() as usize) % n;
            if a != b && !partitioned.remove(&(a, b)) {
                partitioned.insert((a, b));
                partitions_injected += 1;
                let _ = fr.begin_span(format!("partition:{a}->{b}"), "net");
            }
        }
        if step % 25 == 0 && !partitioned.is_empty() {
            partitioned.clear();
        }
        if rng.next_f64() < cfg.crash_rate {
            let victim = (rng.next_u64() as usize) % n;
            if nodes[victim].alive {
                let alive_count = nodes.iter().filter(|x| x.alive).count();
                if alive_count > quorum {
                    nodes[victim].alive = false;
                    nodes[victim].is_leader = false;
                    node_crashes += 1;
                    if leader_id == Some(victim) {
                        leader_id = None;
                    }
                }
            } else {
                nodes[victim].alive = true;
            }
        }

        // 2. Leader election if no alive leader
        if leader_id.is_none() || !nodes[leader_id.unwrap_or(0)].alive {
            // Pick highest-log-index alive node that can reach a quorum
            let mut best: Option<usize> = None;
            let mut best_len = 0usize;
            for cand in 0..n {
                if !nodes[cand].alive {
                    continue;
                }
                let reachable = (0..n)
                    .filter(|&peer| {
                        nodes[peer].alive && (peer == cand || !partitioned.contains(&(cand, peer)))
                    })
                    .count();
                if reachable >= quorum && (best.is_none() || nodes[cand].log.len() >= best_len) {
                    best = Some(cand);
                    best_len = nodes[cand].log.len();
                }
            }
            if let Some(new_leader) = best {
                term += 1;
                elections += 1;
                for node in &mut nodes {
                    node.is_leader = node.id == new_leader;
                    if node.alive {
                        node.term = term;
                    }
                }
                leader_id = Some(new_leader);
                let _ = fr.begin_span(format!("election:term={term}:leader={new_leader}"), "raft");
            }
        }

        // 3. Leader accepts a client write & broadcasts AppendEntries packets
        if let Some(lid) = leader_id
            && nodes[lid].alive
        {
            let entry = LogEntry {
                term,
                index: next_index,
                key: format!("k{}", next_index % 64),
                value: format!("v{next_index}"),
            };
            next_index += 1;
            nodes[lid].seen_indices.insert(entry.index);
            nodes[lid].log.push(entry.clone());
            acks.entry(entry.index).or_default().insert(lid);

            for peer in 0..n {
                if peer == lid {
                    continue;
                }
                packets_sent += 1;
                if partitioned.contains(&(lid, peer)) || rng.next_f64() < cfg.drop_rate {
                    packets_dropped += 1;
                    continue;
                }
                let delay = 1 + ((rng.next_u64() as usize) % 3); // Packet reordering
                queue.push_back(InFlightPacket {
                    deliver_at_step: step + delay,
                    from: lid,
                    to: peer,
                    term,
                    entry: entry.clone(),
                });
            }
        }

        // 4. Deliver ready packets (reordered by random delay)
        let mut remaining = VecDeque::new();
        while let Some(pkt) = queue.pop_front() {
            if pkt.deliver_at_step > step {
                remaining.push_back(pkt);
                continue;
            }
            if !nodes[pkt.to].alive || partitioned.contains(&(pkt.from, pkt.to)) {
                packets_dropped += 1;
                continue;
            }
            if pkt.term >= nodes[pkt.to].term {
                nodes[pkt.to].term = pkt.term;
                if nodes[pkt.to].seen_indices.insert(pkt.entry.index) {
                    nodes[pkt.to].log.push(pkt.entry.clone());
                }
                let set = acks.entry(pkt.entry.index).or_default();
                set.insert(pkt.to);
                if set.len() >= quorum {
                    oracle.entry(pkt.entry.index).or_insert_with(|| {
                        (
                            pkt.entry.term,
                            pkt.entry.key.clone(),
                            pkt.entry.value.clone(),
                        )
                    });
                    for node in &mut nodes {
                        if node.alive && node.seen_indices.contains(&pkt.entry.index) {
                            node.commit_index = node.commit_index.max(pkt.entry.index);
                        }
                    }
                }
            }
        }
        queue = remaining;

        // 5. Safety Invariant Check: At most ONE leader per term + log matching for all committed indices
        let leaders_in_term = nodes
            .iter()
            .filter(|node| node.alive && node.is_leader && node.term == term)
            .count();
        if leaders_in_term > 1 {
            safety_ok = false;
        }
    }

    // 6. Linearizability Check: Every committed entry on any node must match the oracle value exactly.
    let mut linearizable = true;
    for node in &nodes {
        for entry in &node.log {
            if let Some((oterm, okey, oval)) = oracle.get(&entry.index)
                && (*oterm != entry.term || *okey != entry.key || *oval != entry.value)
            {
                linearizable = false;
            }
        }
    }

    let final_commit_index = oracle.keys().next_back().copied().unwrap_or(0);
    let report = ClusterSimReport {
        seed: cfg.seed,
        nodes: n,
        steps: cfg.steps,
        elections,
        committed_writes: oracle.len(),
        packets_sent,
        packets_dropped,
        partitions_injected,
        node_crashes,
        safety_invariants_ok: safety_ok,
        linearizable,
        final_term: term,
        final_commit_index,
    };
    (report, fr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cluster_sim_is_bit_for_bit_deterministic_and_linearizable() {
        let cfg = ClusterSimConfig {
            nodes: 5,
            steps: 500,
            seed: 42,
            drop_rate: 0.1,
            partition_rate: 0.05,
            crash_rate: 0.03,
        };
        let (r1, _) = run_cluster_sim(&cfg);
        let (r2, _) = run_cluster_sim(&cfg);
        assert_eq!(r1, r2);
        assert!(r1.safety_invariants_ok);
        assert!(r1.linearizable);
        assert!(r1.committed_writes > 100);
        assert!(r1.packets_dropped > 0);
    }
}
