// Copyright (c) 2026 KylinSoft Co., Ltd.
// heap-analyser is licensed under Mulan PSL v2.
// You can use this software according to the terms and conditions of the Mulan PSL v2.
// You may obtain a copy of Mulan PSL v2 at:
//         http://license.coscl.org.cn/MulanPSL2
// THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
// EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
// MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
// See the Mulan PSL v2 for more details.

//! Fold chunk events and free-list results into per-arena allocated/free totals.
//!
//! Three sources decide a chunk's fate, in this order:
//!   1. tcache — a chunk whose `PREV_INUSE` says "in use" but whose user address
//!      is in a tcache bin is actually free (glibc doesn't clear the neighbour's
//!      bit for tcache/fastbin puts).
//!   2. fastbins — a walked chunk whose address is in its size's fastbin is free.
//!   3. everything the walk marked free via a cleared `PREV_INUSE`.
//!
//! A partial heap walk only accounts for the chunks it reached.

use std::collections::BTreeMap;

use crate::glibc::DetectedLayout;
use crate::problem::Problem;

use super::fastbin::FastbinBinResult;
use super::walk::ChunkEvent;

/// A running count/bytes total plus a size→count histogram.
#[derive(Default)]
pub struct SizeTally {
    pub count: u64,
    pub bytes: u64,
    /// Payload size → number of chunks. Bytes for a bucket are `size * count`.
    pub histogram: BTreeMap<u64, u64>,
}

impl SizeTally {
    fn add(&mut self, size: u64) {
        self.count = self.count.saturating_add(1);
        self.bytes = self.bytes.saturating_add(size);
        let e = self.histogram.entry(size).or_default();
        *e = e.saturating_add(1);
    }
}

pub struct BinTally<S = u64> {
    pub index: u32,
    pub size: S,
    pub count: u64,
    pub bytes: u64,
}

#[derive(Default)]
pub struct FreeStats {
    pub tally: SizeTally,
    pub fastbins: Vec<BinTally>,
    /// Tcache holder TID -> (chunk count, payload bytes) for this arena.
    pub tcache_by_thread: BTreeMap<i32, (u64, u64)>,
    pub tcache_bins: Vec<BinTally<Option<u64>>>,
}

pub struct ArenaStats {
    pub allocated: SizeTally,
    pub free: FreeStats,
    pub overhead_count: u64,
    pub overhead_bytes: u64,
}

/// Count the cached chunks reached by this arena walk, grouped by holder and bin.
///
/// ```text
/// next chunk's PREV_INUSE
///   *-- 0 -> ordinary free
///   \-- 1 -> look up the user address in all threads' tcache lists
///              *-- miss -> fastbin match?  yes -> free    no -> allocated
///              \-- hit  -> charge free once, then group the same chunk
///                           *-- by_thread[TID] += (1, payload)
///                           \-- bins[bin]      += (1, payload)
///
/// LP64 payload per arena chunk = (raw_size & ~7) - 8 bytes
/// 2.38-2.41    small bin #0     2 * 24         =   48 B
/// 2.42-2.44    large bin #66    4104 + 4120    = 8224 B
/// ```
///
/// Tcache leaves `PREV_INUSE` set.  The walk determines the arena, while
/// the address identifies the holder even after a cross-thread free.
/// Only walked chunks count.  A large bin can mix sizes, so sum the
/// observed payloads.  Thread and bin totals cover the same bytes.
pub fn accumulate(
    layout: &DetectedLayout,
    arena_index: u32,
    events: &[ChunkEvent],
    tcache_membership: &std::collections::HashMap<u64, (i32, u32)>,
    fastbin_results: &[FastbinBinResult],
    walk_complete: bool,
) -> (ArenaStats, Vec<Problem>) {
    let header_size = u64::from(layout.header_size);
    let mut allocated = SizeTally::default();
    let mut free = SizeTally::default();
    let mut tcache_by_thread = BTreeMap::new();
    let mut tcache_bins = BTreeMap::new();
    let mut fastbin_counts: BTreeMap<_, _> = fastbin_results
        .iter()
        .filter(|fb| fb.count != 0)
        .map(|fb| (fb.size, (fb, 0u64)))
        .collect();
    let mut problems = Vec::new();

    for ev in events {
        if ev.prev_inuse_says_in_use {
            if let Some(&(thread_id, bin_index)) = tcache_membership.get(&ev.user_addr) {
                // Source 1: parked in a tcache bin, so really free.
                free.add(ev.user_size);
                let (count, bytes) = tcache_by_thread.entry(thread_id).or_insert((0u64, 0u64));
                *count = count.saturating_add(1);
                *bytes = bytes.saturating_add(ev.user_size);
                let bin = tcache_bins.entry(bin_index).or_insert(BinTally {
                    index: bin_index,
                    size: Some(ev.user_size),
                    count: 0,
                    bytes: 0,
                });
                // A large tcache bin can hold more than one chunk size.
                if bin.size != Some(ev.user_size) {
                    bin.size = None;
                }
                bin.count = bin.count.saturating_add(1);
                bin.bytes = bin.bytes.saturating_add(ev.user_size);
                continue;
            }
            if let Some((fb, count)) = fastbin_counts.get_mut(&ev.user_size) {
                if ev
                    .size_field_addr
                    .checked_sub(u64::from(layout.word_size))
                    .is_some_and(|addr| fb.chunk_addrs.contains(&addr))
                {
                    free.add(ev.user_size);
                    *count += 1;
                    continue;
                }
            }
            allocated.add(ev.user_size);
        } else {
            // Source 3: walk already saw this as free.
            free.add(ev.user_size);
        }
    }

    let mut fastbins = Vec::new();
    for (fb, count) in fastbin_counts.into_values() {
        if walk_complete && count != fb.count {
            problems.push(Problem::StatsInconsistent {
                arena: arena_index,
                size: fb.size,
                reason: "fastbin nodes did not match walked chunks of this size".to_string(),
            });
        }
        if count == 0 {
            continue;
        }
        fastbins.push(BinTally {
            index: fb.index,
            size: fb.size,
            count,
            bytes: fb.size.saturating_mul(count),
        });
    }

    // Every walked chunk carries one header word of overhead.
    let overhead_count = events.len() as u64;
    let overhead_bytes = overhead_count.saturating_mul(header_size);

    let stats = ArenaStats {
        allocated,
        free: FreeStats {
            tally: free,
            fastbins,
            tcache_by_thread,
            tcache_bins: tcache_bins.into_values().collect(),
        },
        overhead_count,
        overhead_bytes,
    };
    (stats, problems)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::glibc::test_layout;

    fn event(user_addr: u64, user_size: u64, in_use: bool) -> ChunkEvent {
        ChunkEvent {
            size_field_addr: user_addr - 8,
            user_addr,
            user_size,
            full_size: user_size + 8,
            prev_inuse_says_in_use: in_use,
        }
    }

    fn tcache_bins(index: u32, sizes: &[u64]) -> serde_json::Value {
        let mut membership = HashMap::new();
        let events: Vec<_> = sizes
            .iter()
            .enumerate()
            .map(|(i, &size)| {
                let addr = 0x10000 * (i as u64 + 1);
                membership.insert(addr, (7, index));
                event(addr, size, true)
            })
            .collect();
        let (stats, problems) = accumulate(&test_layout(8), 0, &events, &membership, &[], true);
        assert!(problems.is_empty());
        let report = crate::report::model::ArenaReport::build(0, true, None, vec![], &[], &stats);
        serde_json::to_value(report.free.tcache.bins).unwrap()
    }

    #[test]
    fn large_tcache_bin_uses_observed_chunk_size() {
        assert_eq!(
            tcache_bins(66, &[4104; 7]),
            serde_json::json!([{"index":66, "size":4104, "count":7, "bytes":28728}])
        );
    }

    #[test]
    fn mixed_tcache_bin_has_no_single_size() {
        assert_eq!(
            tcache_bins(66, &[4104, 4120, 4104]),
            serde_json::json!([{"index":66, "size":null, "count":3, "bytes":12328}])
        );
    }

    #[test]
    fn tcache_by_thread_counts_only_walked_chunks() {
        let events = [
            event(0x100, 24, true),
            event(0x200, 24, true),
            event(0x300, 88, true),
        ];
        let membership = HashMap::from([
            (0x100, (9, 0)),
            (0x200, (7, 0)),
            (0x300, (9, 4)),
            (0x400, (7, 0)), // Cached but not walked in this arena.
        ]);
        let (stats, _) = accumulate(&test_layout(8), 0, &events, &membership, &[], true);
        let report = crate::report::model::ArenaReport::build(0, true, None, vec![7], &[], &stats);
        assert_eq!(report.free.tcache.tcache_threads, [7, 9]);
        assert_eq!(
            serde_json::to_value(report.free.tcache.by_thread).unwrap(),
            serde_json::json!([
                {"thread_id": 7, "count": 1, "bytes": 24},
                {"thread_id": 9, "count": 2, "bytes": 112}
            ])
        );
    }

    #[test]
    fn splits_allocated_free_tcache_fastbin() {
        // Four walked chunks: two in use (one of them tcached), two free.
        let events = [
            event(0x100, 24, true),  // allocated
            event(0x200, 24, true),  // in tcache -> free
            event(0x300, 40, false), // free (source 3)
            event(0x400, 24, true),  // allocated, but a fastbin will claim it
        ];
        let mut membership = HashMap::new();
        membership.insert(0x200u64, (7i32, 0u32));
        // One fastbin bin, size 24, holding 1 chunk.
        let fastbins = [FastbinBinResult {
            index: 0,
            size: 24,
            count: 1,
            chunk_addrs: [0x3f0].into(),
        }];

        let layout = test_layout(8);
        let (stats, problems) = accumulate(&layout, 0, &events, &membership, &fastbins, true);
        assert!(problems.is_empty(), "{problems:?}");
        // allocated: started with 0x100 and 0x400 (24 each) = 2, minus 1 fastbin = 1.
        assert_eq!(stats.allocated.count, 1);
        assert_eq!(stats.allocated.bytes, 24);
        // free: tcache(1) + source3(1) + fastbin(1) = 3.
        assert_eq!(stats.free.tally.count, 3);
        assert_eq!(stats.free.tcache_by_thread, [(7, (1, 24))].into());
        assert_eq!(stats.free.tcache_bins.len(), 1);
        assert_eq!(stats.free.tcache_bins[0].count, 1);
        assert_eq!(stats.free.tcache_bins[0].size, Some(24));
        assert_eq!(stats.free.tcache_bins[0].bytes, 24);
        assert_eq!(stats.free.fastbins[0].count, 1);
        assert_eq!(stats.free.fastbins[0].size, 24);
        // overhead: 4 chunks * 8.
        assert_eq!(stats.overhead_count, 4);
        assert_eq!(stats.overhead_bytes, 32);
    }

    #[test]
    fn unmatched_fastbin_on_complete_walk_flags_inconsistency() {
        let events = [event(0x100, 24, false)]; // one free chunk, none allocated at size 24
        let membership = HashMap::new();
        let fastbins = [FastbinBinResult {
            index: 0,
            size: 24,
            count: 2,
            chunk_addrs: [0xf0, 0x1f0].into(),
        }];
        let layout = test_layout(8);
        let (stats, problems) = accumulate(&layout, 1, &events, &membership, &fastbins, true);
        assert_eq!(stats.allocated.count, 0);
        assert_eq!(stats.free.tally.count, 1);
        assert!(stats.free.fastbins.is_empty());
        assert!(matches!(
            problems.as_slice(),
            [Problem::StatsInconsistent {
                arena: 1,
                size: 24,
                ..
            }]
        ));
    }

    #[test]
    fn partial_walk_counts_only_fastbin_members_in_the_walked_region() {
        // The unwalked member has the same size as both small walked chunks.
        let events = [
            event(0x100, 24, true),
            event(0x200, 24, true),
            event(0x300, 40, true),
        ];
        let fb = FastbinBinResult {
            index: 0,
            size: 24,
            count: 2,
            chunk_addrs: [0x1f0, 0x3f0].into(),
        };
        let (stats, problems) =
            accumulate(&test_layout(8), 0, &events, &HashMap::new(), &[fb], false);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!((stats.allocated.count, stats.allocated.bytes), (2, 64));
        assert_eq!(stats.allocated.histogram, [(24, 1), (40, 1)].into());
        assert_eq!((stats.free.tally.count, stats.free.tally.bytes), (1, 24));
        assert_eq!(stats.free.tally.histogram, [(24, 1)].into());
        assert_eq!(stats.free.fastbins[0].count, 1);
        assert_eq!(
            stats.allocated.count + stats.free.tally.count,
            stats.overhead_count
        );
    }
}
