// Copyright (c) 2026 KylinSoft Co., Ltd.
// heap-analyser is licensed under Mulan PSL v2.
// You can use this software according to the terms and conditions of the Mulan PSL v2.
// You may obtain a copy of Mulan PSL v2 at:
//         http://license.coscl.org.cn/MulanPSL2
// THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
// EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
// MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
// See the Mulan PSL v2 for more details.

//! Per-thread tcache traversal.
//!
//! tcache is thread-local: the `tcache_perthread_struct` is reached through the
//! thread's TLS block, and its `entries[i]` point at *user* addresses (a
//! tcache_entry's `next` is at offset 0 of the payload). Like fastbins the chain
//! is safe-linked on glibc ≥ 2.32, revealed with the storage location as key.

use std::collections::HashSet;

use crate::elf::MemReader;
use crate::error::Result;
use crate::glibc::DetectedLayout;
use crate::problem::Problem;

use super::fastbin::reveal;

// Maximum configurable per-bin tcache count in glibc 2.38.
const MAX_CHAIN: usize = u16::MAX as usize;

/// Resolve the TLS pointer and skip the two empty-cache sentinels.
///
/// ```text
/// glibc 2.38-2.42    uninitialized -> NULL
/// glibc 2.43-2.44    D = libc base + __tcache_dummy.st_value
///
/// LP64 offsets        0       8                       760     768
/// inactive (760 B)    *-------------------------------*
/// disabled (760 B)            *-------------------------------*
///                     ^       ^
///                     |       \-- 1 byte of padding rounded up to 8
///                     \---------- start of the union
/// ```
///
/// The two views overlap in read-only storage.  A core may omit this page.
/// On LP64 only D and D + 8 are sentinels.  Other non-null pointers follow
/// the usual read path.  TLS read errors propagate to the caller.
pub fn tcache_ptr(
    mem: &impl MemReader,
    layout: &DetectedLayout,
    libc_addr: u64,
    thread_tp: u64,
) -> Result<u64> {
    let ptr = read_tls_var(mem, layout, libc_addr, thread_tp, layout.tcache.value)?;
    let dummy = layout.tcache_dummy;
    let offset = ptr.wrapping_sub(libc_addr.wrapping_add(dummy.value));
    if dummy.present && (offset == 0 || offset == u64::from(layout.word_size)) {
        return Ok(0);
    }
    Ok(ptr)
}

/// Resolve a thread's current `thread_arena` (a `malloc_state` address). Same
/// shape as [`tcache_ptr`], reaching a different TLS variable. Requires
/// `thread_arena` to be present (checked by the caller).
pub fn read_thread_arena(
    mem: &impl MemReader,
    layout: &DetectedLayout,
    libc_addr: u64,
    thread_tp: u64,
) -> Result<u64> {
    read_tls_var(mem, layout, libc_addr, thread_tp, layout.thread_arena.value)
}

/// A TLS variable's value = `*(thread_tp + *libc_tp_offset + var_offset)`, where
/// `libc_tp_offset` is stored at the TP-offset relocation's target.
fn read_tls_var(
    mem: &impl MemReader,
    layout: &DetectedLayout,
    libc_addr: u64,
    thread_tp: u64,
    var_offset: u64,
) -> Result<u64> {
    let Some(reloc) = layout.tp_off_reloc_addr else {
        return Ok(0);
    };
    let libc_tp_offset = mem.read_u64(libc_addr.wrapping_add(reloc))?;
    // Adding real runtime addresses/offsets read from the core; the sum was a
    // live virtual address, and the read that follows validates the mapping.
    let addr = thread_tp
        .wrapping_add(libc_tp_offset)
        .wrapping_add(var_offset);
    mem.read_u64(addr)
}

pub struct TcacheBinResult {
    pub index: u32,
    pub user_addrs: Vec<u64>,
}

/// Walk one tcache bin from `head` (a user address). `head == 0` is empty.
pub fn walk_tcache_bin(
    mem: &impl MemReader,
    layout: &DetectedLayout,
    head: u64,
    thread_id: i32,
    bin_index: u32,
) -> (TcacheBinResult, Vec<Problem>) {
    let mut result = TcacheBinResult {
        index: bin_index,
        user_addrs: Vec::new(),
    };
    let mut problems = Vec::new();
    if head == 0 {
        return (result, problems);
    }

    let mut visited = HashSet::new();
    let mut cur = head;

    loop {
        if !visited.insert(cur) {
            problems.push(Problem::TcacheCycleDetected {
                thread_id,
                bin_index,
            });
            break;
        }
        if visited.len() > MAX_CHAIN {
            problems.push(Problem::TcacheLimitExceeded {
                thread_id,
                bin_index,
                limit: MAX_CHAIN,
            });
            break;
        }
        result.user_addrs.push(cur);

        let stored = match mem.read_u64(cur) {
            Ok(v) => v,
            Err(_) => {
                problems.push(Problem::TcacheChunkReadFailed {
                    thread_id,
                    bin_index,
                    address: format!("{cur:#x}"),
                });
                break;
            }
        };
        // The next pointer is stored *at* the current entry, so `cur` is the key.
        let next = reveal(layout, cur, stored);
        if next == 0 {
            break;
        }
        cur = next;
    }
    (result, problems)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::glibc::test_layout;
    use crate::heap::test_support::FakeMem;

    #[test]
    fn walks_safe_linked_entries() {
        let mut layout = test_layout(8);
        layout.capabilities.has_safe_linking = true;
        let (e0, e1, e2) = (0x1010u64, 0x2010u64, 0x3010u64);
        let mut mem = FakeMem::new();
        mem.set(e0, e1 ^ (e0 >> 12));
        mem.set(e1, e2 ^ (e1 >> 12));
        mem.set(e2, e2 >> 12); // tail: real pointer 0, safe-linked

        let (result, problems) = walk_tcache_bin(&mem, &layout, e0, 7, 0);
        assert!(problems.is_empty());
        assert_eq!(result.user_addrs, vec![e0, e1, e2]);
    }

    #[test]
    fn distinguishes_chain_end_cycle_and_limit_at_the_last_entry() {
        let mut layout = test_layout(8);
        layout.capabilities.has_safe_linking = false;
        let head = 0x1010;
        let last = head + (MAX_CHAIN as u64 - 1) * 32;
        let mut mem = FakeMem::new();
        for entry in (head..last).step_by(32) {
            mem.set(entry, entry + 32);
        }
        mem.set(last + 32, 0);

        let cycle = Problem::TcacheCycleDetected {
            thread_id: 7,
            bin_index: 0,
        };
        let limit = Problem::TcacheLimitExceeded {
            thread_id: 7,
            bin_index: 0,
            limit: 65_535,
        };
        for (tail, expected) in [(0, vec![]), (head, vec![cycle]), (last + 32, vec![limit])] {
            mem.set(last, tail);
            let (result, problems) = walk_tcache_bin(&mem, &layout, head, 7, 0);
            assert_eq!(result.user_addrs.len(), 65_535);
            assert_eq!(result.user_addrs.last(), Some(&last));
            assert_eq!(problems, expected);
        }
    }

    #[test]
    fn read_failure_is_partial() {
        let mut layout = test_layout(8);
        layout.capabilities.has_safe_linking = false;
        let (e0, e1) = (0x1010u64, 0x2010u64);
        let mut mem = FakeMem::new();
        mem.set(e0, e1); // e1 itself is not mapped
        let (result, problems) = walk_tcache_bin(&mem, &layout, e0, 7, 3);
        assert_eq!(result.user_addrs, vec![e0, e1]);
        assert!(matches!(
            problems.as_slice(),
            [Problem::TcacheChunkReadFailed {
                thread_id: 7,
                bin_index: 3,
                ..
            }]
        ));
    }

    #[test]
    fn tcache_ptr_reads_through_tls() {
        let mut layout = test_layout(8); // tp_off_reloc_addr Some(0), tcache.value 0
        let libc = 0x400000u64;
        let tp = 0x7f0000u64;
        let tp_offset = 0x40u64;
        let base = 0x8888u64;
        let mut mem = FakeMem::new();
        mem.set(libc, tp_offset); // *reloc = libc_tp_offset
        mem.set(tp + tp_offset, base); // *(tp + off + 0) = tcache base
        assert_eq!(tcache_ptr(&mem, &layout, libc, tp).unwrap(), base);

        layout.tcache_dummy.value = 0x200;
        layout.tcache_dummy.present = true;
        let dummy = libc + layout.tcache_dummy.value;
        for (ptr, expected) in [(dummy, 0), (dummy + 8, 0), (dummy + 16, dummy + 16)] {
            mem.set(tp + tp_offset, ptr);
            assert_eq!(tcache_ptr(&mem, &layout, libc, tp).unwrap(), expected);
        }
    }
}
