# heap-analyser

[English](README.md) | [中文](README.zh.md)

Analyse the glibc `malloc` heap of an ELF core dump and print a machine-readable
JSON report: per-arena allocated/free totals, size histograms, and the contents
of the fastbin and tcache free lists, together with the arena and direct-mmap
system memory currently managed by glibc malloc.

It reads glibc's internal structures (`malloc_state`, `malloc_par`, `_heap_info`,
`tcache_perthread_struct`) out of a core, so it needs a **reference libc with
symbols** to know where those structures and their fields are.

Per-thread tcache reporting has been tested on x86-64 Linux cores with glibc
2.38 through 2.44.

## Build

```sh
cargo build --release
```

## Usage

```
heap-analyser report <coredump> [--libc PATH] [--libc-debug PATH] [--force-libc MAPPED_PATH]
heap-analyser check  --libc PATH [--libc-debug PATH]
```

### `report`

Analyse a core and print the heap report to stdout as JSON.

```sh
heap-analyser report ./core.1234 --libc ./libc.so.6.full
```

- `--libc PATH` — the runtime libc used by the core. If omitted, the mapped
  local libc is used. Without `--libc-debug`, this file must still have symbols.
- `--libc-debug PATH` — matching debuginfo for a stripped `--libc`. Its ELF ABI
  and build-id (or the runtime libc's `.gnu_debuglink` CRC) must match.
- `--force-libc MAPPED_PATH` — trust the mapping whose path is `MAPPED_PATH` as
  libc without verifying its build-id/content. `verified` in the output is then
  `false`.

### `check`

Report whether a given libc exposes the symbols and layout the analyser needs —
useful for confirming you have the right reference file before analysing a core.

```sh
heap-analyser check --libc ./libc.so.6.full
```

`supported: true` means the basic arena/heap/chunk analysis will work. Non-fatal
gaps (e.g. a missing TP-offset relocation, which disables tcache/thread data)
still leave `supported: true` — always read the `problems` array too.

## Getting a usable libc

A production libc usually comes with a separate debuginfo file. The analyser
needs both:

- the stripped `libc.so.6` has the TLS relocations but lacks internal malloc symbols;
- the `*.debug` companion has the symbols but its `.rela.dyn`/`.gnu.version_d`
  are `NOBITS`.

Pass both files directly:

```sh
heap-analyser report core.1234 \
    --libc /usr/lib64/libc.so.6 \
    --libc-debug /usr/lib/debug/.../libc.so.6-<ver>.debug
```

Alternatively, combine them with `eu-unstrip`:

```sh
eu-unstrip /usr/lib64/libc.so.6 \
           /usr/lib/debug/.../libc.so.6-<ver>.debug \
           -o libc.so.6.full
heap-analyser report core.1234 --libc libc.so.6.full
```

`heap-analyser check --libc libc.so.6.full` should then report `supported: true`
with no `missing_relocation` / `unknown_glibc_version` problems.

## Output

`report` prints one JSON document to stdout (`schema_version: 1`). Example, for a
process that kept 7 allocations and freed several chunks — some small ones into
the tcache and a fastbin, plus one larger coalesced chunk that landed in an
ordinary (unsorted/small/large) bin:

```json
{
  "schema_version": 1,
  "tool_version": "1.0.0",
  "core_path": "./core.1234",
  "libc": {
    "path": "/usr/lib64/libc.so.6",
    "identity": { "kind": "build_id", "value": "3b82ea8fa1e83533f190fee3263379bed261884a" },
    "verified": true
  },
  "glibc_capabilities": {
    "layout_source": "dwarf",
    "has_tcache": true,
    "has_safe_linking": true,
    "version_source": "gnu_version_d"
  },
  "glibc_malloc": {
    "arena_system_bytes": 8192,
    "direct_mmap_count": 0,
    "direct_mmap_bytes": 0,
    "total_system_bytes": 8192
  },
  "problems": [],
  "arenas": [
    {
      "index": 0,
      "is_main": true,
      "system_mem": 8192,
      "attached_threads": [1234],
      "heaps": { "count": 1, "total_bytes": 7568, "committed_bytes": 7568 },
      "allocated": {
        "count": 7,
        "bytes": 6584,
        "size_histogram": [
          { "size": 24,   "count": 1, "bytes": 24 },
          { "size": 104,  "count": 1, "bytes": 104 },
          { "size": 200,  "count": 1, "bytes": 200 },
          { "size": 504,  "count": 1, "bytes": 504 },
          { "size": 648,  "count": 1, "bytes": 648 },
          { "size": 1000, "count": 1, "bytes": 1000 },
          { "size": 4104, "count": 1, "bytes": 4104 }
        ]
      },
      "free": {
        "count": 14,
        "bytes": 816,
        "fastbins": [
          { "index": 0, "size": 24, "count": 3, "bytes": 72 }
        ],
        "tcache": {
          "tcache_threads": [1234],
          "by_thread": [
            { "thread_id": 1234, "count": 10, "bytes": 432 }
          ],
          "bins": [
            { "index": 0, "size": 24, "count": 7, "bytes": 168 },
            { "index": 4, "size": 88, "count": 3, "bytes": 264 }
          ]
        },
        "size_histogram": [
          { "size": 24,  "count": 10, "bytes": 240 },
          { "size": 88,  "count": 3,  "bytes": 264 },
          { "size": 312, "count": 1,  "bytes": 312 }
        ]
      },
      "overhead": { "count": 21, "bytes": 168 }
    }
  ]
}
```

### Field reference

**Top level**

| Field | Meaning |
|---|---|
| `schema_version` | Output schema version; bumped only on a breaking change. |
| `tool_version` | `heap-analyser` version that produced the report. |
| `core_path` | Path of the analysed core dump. |
| `libc` | Which reference libc was used, and how it was matched. |
| `glibc_capabilities` | glibc features detected from the reference libc. |
| `glibc_malloc` | Arena, direct-mmap, and total system memory currently managed by glibc malloc. |
| `problems` | Recoverable issues (see *Problem kinds*); `[]` means a clean analysis. |
| `arenas` | Per-arena results, `index` 0 first. |

**`libc`**

| Field | Meaning |
|---|---|
| `path` | The libc mapping's path as recorded in the core (`NT_FILE`). |
| `identity.kind` | `build_id` (preferred) or `content_hash` (fallback when the libc has no build-id note). |
| `identity.value` | Lowercase hex: the build-id, or the SHA-256 of the libc's first page. |
| `verified` | `true` if the mapping was matched against the reference libc's identity; `false` if `--force-libc` bypassed the check. |

**`glibc_capabilities`**

| Field | Meaning |
|---|---|
| `layout_source` | `dwarf` when the malloc structure layout came from validated DWARF; otherwise `builtin`. |
| `has_tcache` | tcache present (glibc ≥ 2.26). |
| `has_safe_linking` | free-list pointer mangling in effect (glibc ≥ 2.32); governs whether fastbin/tcache pointers are de-obfuscated. |
| `version_source` | `gnu_version_d` (version read from the libc's `.gnu.version_d`) or `assumed_default` (detection failed; safe-linking assumed on). |

**`glibc_malloc`**

| Field | Meaning |
|---|---|
| `arena_system_bytes` | Sum of all `arenas[].system_mem` values. Available only when the arena ring is complete and every value can be read. |
| `direct_mmap_count` | Number of live direct-mmap allocations, read from `mp_.n_mmaps`. |
| `direct_mmap_bytes` | Total mapping bytes of direct-mmap allocations, read from `mp_.mmapped_mem`. |
| `total_system_bytes` | `arena_system_bytes + direct_mmap_bytes`: the total system memory currently managed by glibc malloc. |

These fields are `null` when they cannot be read reliably. They depend on validated DWARF member layouts; an unavailable optional field does not affect the existing heap/chunk analysis.

**Each arena**

| Field | Meaning |
|---|---|
| `index` | `0` is the main arena; secondary (per-thread) arenas are `1`, `2`, … |
| `is_main` | Whether this is the main arena. |
| `system_mem` | Total bytes currently obtained from the system and managed by this arena; `null` when it cannot be read reliably. |
| `attached_threads` | Thread IDs currently bound to this arena. A thread with a null `thread_arena` is not listed under any arena. |
| `heaps.count` | Number of heap segments in this arena. |
| `heaps.total_bytes` | In-use extent of the arena's heaps, in bytes. |
| `heaps.committed_bytes` | Bytes actually committed (`mprotect`ed); equals `total_bytes` for the main arena. |
| `allocated.count` / `.bytes` | In-use chunks and their **payload** bytes (payload = chunk size − the one-word header). |
| `allocated.size_histogram[]` | Buckets `{ size, count, bytes = size × count }`, ascending by payload size. |
| `free.count` / `.bytes` | Free chunks and payload bytes, across all three sources: tcache, fastbins, and ordinary free chunks (the unsorted/small/large bins and coalesced free space). |
| `free.fastbins[]` | Per fastbin `{ index, size, count, bytes }` (payload `size`); only chunks found by the heap walk are counted. Empty bins are omitted. |
| `free.tcache.tcache_threads` | IDs of threads holding cached chunks from this arena, in ascending order. These can differ from `attached_threads` after a cross-thread free. |
| `free.tcache.by_thread[]` | One entry per `thread_id`, in the same order as `tcache_threads`. `count` is the number of chunks from this arena held in that thread's tcache. `bytes` is their total payload size. Only chunks found by the heap walk are counted. |
| `free.tcache.bins[]` | Per non-empty bin: `count` is the number of observed chunks and `bytes` is their total payload size. `size` is the common payload size, or `null` if the bin contains different sizes. |
| `free.size_histogram[]` | Payload-size buckets over **all** free chunks — all three sources combined. It is *not* just `fastbins` + `tcache`: it also covers ordinary free chunks, which have no dedicated array here, so it can list sizes (like the 312-byte bucket above) that appear in neither `fastbins[]` nor `tcache.bins[]`. |
| `overhead.count` / `.bytes` | Total chunk count and total header overhead (one word per chunk). |

All `bytes` under `allocated`, `free`, and `*_histogram` count **payload only**.
`overhead.bytes` is the header total, and `allocated.count + free.count == overhead.count`.

`free.tcache` is always present. Its three arrays are empty when no tcache chunks
are identified. Check `problems` for incomplete TLS or heap traversal.

`by_thread` and `bins` group the same cached chunks by thread and by size bin.
In the example, thread 1234 holds 10 chunks totalling 432 bytes (168 + 264).
These bytes are already included in `free.bytes`. To get a thread's total
across the process, sum its `by_thread` entries across all arenas.

`system_mem` includes allocated and free chunks, the top chunk, allocator
metadata, and fragmentation. Direct-mmap allocations do not belong to an arena;
a secondary arena heap still belongs to its arena even when it was created with
`mmap`. `total_system_bytes` is allocator system footprint, not requested bytes
or RSS/PSS.

### Problem kinds

Each entry in `problems` is an object with a `kind` field plus context fields
(`arena`, `thread_id`, `bin_index`, `address`, `size`, `limit`, `reason`, `symbol`,
`machine` — whichever apply). New non-fatal kinds may be added; consumers should
ignore kinds they do not recognise. The current kinds are:

| `kind` | Meaning | Fatal? |
|---|---|---|
| `missing_symbol` | A required glibc symbol (`main_arena` / `mp_`) is absent. | yes |
| `unsupported_arch` | The core's `e_machine` is not implemented. | yes |
| `duplicate_symbol` | A symbol was defined more than once with differing values; the first was used. | no |
| `missing_relocation` | The TP-offset relocation is absent; tcache / `thread_arena` data can't be read. | no |
| `missing_build_id` | The reference libc has no build-id; identity fell back to a content hash. | no |
| `unknown_glibc_version` | Version detection failed; safe-linking was assumed on. | no |
| `dwarf_layout_fallback` | DWARF layout is missing or unusable. If libc differs from the built-in layout, arena, heap and free chunk statistics may be inaccurate. | no |
| `fastbin_cycle_detected` | A fastbin chain revisited a chunk. | no |
| `fastbin_limit_exceeded` | More than 1,000,000 chunks in one fastbin; only the first 1,000,000 are counted. | no |
| `fastbin_chunk_read_failed` | A fastbin head/node read failed; the bin count is partial. | no |
| `tcache_cycle_detected` | A tcache chain revisited an entry. | no |
| `tcache_limit_exceeded` | More than 65,535 entries in one thread's tcache bin; only the first 65,535 are counted. | no |
| `tcache_chunk_read_failed` | A tcache head/node read failed; the bin is partial. | no |
| `duplicate_tcache_entry` | The same chunk appears in two tcache bins/threads (a double-free indicator). | no |
| `chunk_read_failed` | A chunk address was not backed by file content in the core. | no |
| `arena_limit_exceeded` | The arena ring continued beyond 4,096 arenas; the arena list is partial. | no |
| `heap_walk_truncated` | A heap/list walk stopped early (corruption, out-of-region, or a cap); result is partial. At a double fencepost in the main arena, later regions are not scanned for chunks. | no |
| `stats_inconsistent` | A fastbin node did not match an in-use chunk of the expected size on a complete heap walk. | no |
| `thread_tls_resolution_failed` | A thread's TLS couldn't be resolved; its tcache / arena binding is missing. | no |

A *fatal* problem means the analysis is untrustworthy: `report` exits non-zero
and `check` reports `supported: false`. Non-fatal problems leave a usable report
that simply flags the degraded parts.

If a fastbin or tcache bin exceeds its limit, some free chunks may still be
counted as allocated. If the arena list exceeds its limit, `arena_system_bytes`
and `total_system_bytes` are `null`.

Exit codes: `0` on success (including "recovered with non-fatal problems"),
non-zero on a hard failure (bad core, libc not located, required symbol missing).
Hard-failure messages go to stderr; stdout is either a complete JSON document or
empty.

`report` rejects cores whose `NT_FILE` note declares more than 100,000 file mappings.

## Development

```sh
cargo test          # unit + integration tests
cargo clippy --all-targets
cargo fmt --check
```

Unit tests drive the heap traversals against synthetic in-memory layouts;
integration tests cover command-line behavior and error handling.

## License

Licensed under the Mulan Permissive Software License, Version 2
([MulanPSL-2.0](LICENSE)).
