# heap-analyser

[English](README.md) | [中文](README.zh.md)

分析 ELF core dump 中的 glibc `malloc` 堆，输出一份机器可读的 JSON 报告：按 arena 汇总的
已分配/空闲统计、尺寸直方图、fastbin 和 tcache 空闲链表，以及 glibc malloc 当前管理的
arena/direct-mmap 系统空间。

它从 core 里读取 glibc 的内部结构（`malloc_state`、`malloc_par`、`_heap_info`、
`tcache_perthread_struct`），因此需要一个**带符号的参考 libc** 来确定这些结构及其字段的位置。

线程级 tcache 统计已在 glibc 2.38 至 2.44 的 x86-64 Linux core 上验证。

## 构建

```sh
cargo build --release
```

## 用法

```
heap-analyser report <coredump> [--libc PATH] [--libc-debug PATH] [--force-libc MAPPED_PATH]
heap-analyser check  --libc PATH [--libc-debug PATH]
```

### `report`

分析一个 core，将堆报告以 JSON 形式打印到 stdout。

```sh
heap-analyser report ./core.1234 --libc ./libc.so.6.full
```

- `--libc PATH` —— core 使用的运行时 libc。省略时使用 core 里映射的本地 libc；若未指定
  `--libc-debug`，该文件必须仍带符号。
- `--libc-debug PATH` —— stripped `--libc` 对应的 debuginfo；其 ELF ABI 以及 build-id
  （或运行时 libc 的 `.gnu_debuglink` CRC）必须匹配。
- `--force-libc MAPPED_PATH` —— 直接信任路径为 `MAPPED_PATH` 的那个映射为 libc，不校验它的
  build-id/内容。此时输出中的 `verified` 为 `false`。

### `check`

报告某个 libc 是否具备分析器所需的符号与布局——在分析 core 之前，用它确认参考文件是否正确。

```sh
heap-analyser check --libc ./libc.so.6.full
```

`supported: true` 表示基础的 arena/heap/chunk 分析可以进行。非致命的缺口（例如缺少 TP-offset
relocation，会导致 tcache/线程数据不可用）仍会保持 `supported: true`——请务必同时查看
`problems` 数组。

## 获取一个可用的 libc

生产环境的 libc 通常将调试信息单独打包。分析时需要两个文件：

- stripped 的 `libc.so.6` 有 TLS relocation，但缺少 malloc 内部符号；
- `*.debug` 伴随文件有符号，但其 `.rela.dyn`/`.gnu.version_d` 是 `NOBITS`。

可以直接同时传入两个文件：

```sh
heap-analyser report core.1234 \
    --libc /usr/lib64/libc.so.6 \
    --libc-debug /usr/lib/debug/.../libc.so.6-<ver>.debug
```

也可以用 `eu-unstrip` 合成：

```sh
eu-unstrip /usr/lib64/libc.so.6 \
           /usr/lib/debug/.../libc.so.6-<ver>.debug \
           -o libc.so.6.full
heap-analyser report core.1234 --libc libc.so.6.full
```

之后 `heap-analyser check --libc libc.so.6.full` 应报告 `supported: true`，且没有
`missing_relocation` / `unknown_glibc_version` 这类 problem。

## 输出

`report` 向 stdout 打印一份 JSON 文档（`schema_version: 1`）。示例（一个进程：保留了 7 个分配，
并释放了若干 chunk——一些小 chunk 进了 tcache 和一个 fastbin，另有一个较大的、已合并的 chunk
落在普通（unsorted/small/large）bin 里）：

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

### 字段说明

**顶层**

| 字段 | 含义 |
|---|---|
| `schema_version` | 输出 schema 版本；仅在发生破坏性变更时递增。 |
| `tool_version` | 产出该报告的 `heap-analyser` 版本。 |
| `core_path` | 被分析的 core dump 路径。 |
| `libc` | 使用了哪个参考 libc，以及是如何匹配上的。 |
| `glibc_capabilities` | 从参考 libc 探测到的 glibc 能力。 |
| `glibc_malloc` | glibc malloc 当前管理的 arena、direct-mmap 及总系统空间。 |
| `problems` | 可恢复的问题（见*Problem 类型*）；`[]` 表示一次干净的分析。 |
| `arenas` | 按 arena 的结果，`index` 0 在前。 |

**`libc`**

| 字段 | 含义 |
|---|---|
| `path` | 该 libc 映射在 core 里记录的路径（`NT_FILE`）。 |
| `identity.kind` | `build_id`（优先）或 `content_hash`（当 libc 没有 build-id note 时的兜底）。 |
| `identity.value` | 小写十六进制：build-id，或 libc 首页的 SHA-256。 |
| `verified` | 若映射经过参考 libc 身份校验则为 `true`；若被 `--force-libc` 跳过校验则为 `false`。 |

**`glibc_capabilities`**

| 字段 | 含义 |
|---|---|
| `layout_source` | malloc 结构布局来自通过校验的 DWARF 时为 `dwarf`，否则为 `builtin`。 |
| `has_tcache` | 存在 tcache（glibc ≥ 2.26）。 |
| `has_safe_linking` | 空闲链表指针混淆生效（glibc ≥ 2.32）；决定是否对 fastbin/tcache 指针做反混淆。 |
| `version_source` | `gnu_version_d`（版本读自 libc 的 `.gnu.version_d`）或 `assumed_default`（探测失败，默认按启用 safe-linking 处理）。 |

**`glibc_malloc`**

| 字段 | 含义 |
|---|---|
| `arena_system_bytes` | 所有 `arenas[].system_mem` 之和。仅在 arena ring 完整且每个值均可读取时有效。 |
| `direct_mmap_count` | glibc 当前存活的 direct-mmap allocation 数量，来自 `mp_.n_mmaps`。 |
| `direct_mmap_bytes` | direct-mmap allocation 的映射总字节数，来自 `mp_.mmapped_mem`。 |
| `total_system_bytes` | `arena_system_bytes + direct_mmap_bytes`，即 glibc malloc 当前管理的系统空间总量。 |

以上字段无法可靠读取时为 `null`。它们依赖通过校验的 DWARF 字段布局；某个可选字段不可用不会影响原有 heap/chunk 分析。

**每个 arena**

| 字段 | 含义 |
|---|---|
| `index` | `0` 为 main arena；secondary（每线程）arena 为 `1`、`2`、…… |
| `is_main` | 是否为 main arena。 |
| `system_mem` | 该 arena 当前从系统取得且仍由 malloc 管理的总字节数；无法可靠读取时为 `null`。 |
| `attached_threads` | 当前绑定到该 arena 的线程 ID。`thread_arena` 为空的线程不列入任何 arena。 |
| `heaps.count` | 该 arena 的 heap 段数量。 |
| `heaps.total_bytes` | 该 arena 各 heap 的在用字节数之和。 |
| `heaps.committed_bytes` | 实际提交（`mprotect`）的字节数；main arena 下等于 `total_bytes`。 |
| `allocated.count` / `.bytes` | 在用 chunk 数及其 **payload** 字节（payload = chunk 大小 − 一个 word 的头）。 |
| `allocated.size_histogram[]` | 桶 `{ size, count, bytes = size × count }`，按 payload 尺寸升序。 |
| `free.count` / `.bytes` | 空闲 chunk 数及 payload 字节，涵盖全部三个来源：tcache、fastbin，以及普通空闲 chunk（unsorted/small/large bin 与已合并的空闲空间）。 |
| `free.fastbins[]` | 每个 fastbin 的 `{ index, size, count, bytes }`（`size` 为 payload）；只统计堆遍历实际扫到的块，不列空 bin。 |
| `free.tcache.tcache_threads` | 当前缓存了该 arena 中空闲块的线程 ID，按升序排列。跨线程释放后，这些线程可能与 `attached_threads` 不同。 |
| `free.tcache.by_thread[]` | 每个 `thread_id` 对应一条记录，顺序与 `tcache_threads` 一致。`count` 和 `bytes` 分别为该线程缓存的块数和可用字节总数，仅统计在当前 arena 中实际遍历到的块。 |
| `free.tcache.bins[]` | 只列非空桶。`count` 是观察到的块数，`bytes` 是这些块的可用字节总和。块大小相同时，`size` 为该大小；同一桶内大小不同时为 `null`。 |
| `free.size_histogram[]` | 覆盖**全部**空闲 chunk 的 payload 尺寸桶——三个来源合并统计。它**不等于** `fastbins` + `tcache`：普通空闲 chunk 在这里没有单独的数组，因此该直方图可能出现既不在 `fastbins[]`、也不在 `tcache.bins[]` 里的尺寸（如上例中的 312 字节桶）。 |
| `overhead.count` / `.bytes` | chunk 总数，以及头部总开销（每个 chunk 一个 word）。 |

`allocated`、`free` 和 `*_histogram` 下的 `bytes` 只统计 **payload**，不含 chunk 头。
`overhead.bytes` 是头部总量，块数满足 `allocated.count + free.count == overhead.count`。

`free.tcache` 始终存在。没有识别到 tcache 缓存块时，三个数组均为空。
请查看 `problems`，确认 TLS 解析或堆遍历是否完整。

`by_thread` 和 `bins` 分别按线程和尺寸桶汇总同一批缓存块。上例中，线程 1234 缓存了
10 个块，共 432 字节（168 + 264），已经计入 `free.bytes`。要计算某个线程在整个进程中的
缓存总量，可跨所有 arena 汇总该线程的 `by_thread` 记录。

`system_mem` 包含 allocated/free chunk、top chunk、元数据和碎片。direct-mmap allocation 不属于任何
arena；secondary arena 的 heap 即使由 `mmap` 创建，仍计入对应 arena 的 `system_mem`。
`total_system_bytes` 是 allocator system footprint，不是用户请求量，也不是 RSS/PSS。

### Problem 类型

`problems` 中的每一项都是一个带 `kind` 字段的对象，外加相应的上下文字段（`arena`、
`thread_id`、`bin_index`、`address`、`size`、`limit`、`reason`、`symbol`、`machine`——按适用情况）。
后续可能增加新的非致命类型，消费者应忽略无法识别的类型。当前类型如下：

| `kind` | 含义 | 致命? |
|---|---|---|
| `missing_symbol` | 缺少必需的 glibc 符号（`main_arena` / `mp_`）。 | 是 |
| `unsupported_arch` | core 的 `e_machine` 未实现。 | 是 |
| `duplicate_symbol` | 某符号被定义多次且取值不同；采用第一个。 | 否 |
| `missing_relocation` | 缺少 TP-offset relocation；无法读取 tcache / `thread_arena` 数据。 | 否 |
| `missing_build_id` | 参考 libc 无 build-id；身份退化为内容哈希。 | 否 |
| `unknown_glibc_version` | 版本探测失败；默认按启用 safe-linking 处理。 | 否 |
| `dwarf_layout_fallback` | 缺少可用的 DWARF 布局，已使用内置布局。若与目标 libc 的布局不同，arena、heap 和空闲块统计可能不准确。 | 否 |
| `fastbin_cycle_detected` | fastbin 链重复访问同一 chunk，说明链中有环。 | 否 |
| `fastbin_limit_exceeded` | 单条 fastbin 链超过 100 万个 chunk，只统计前 100 万个。 | 否 |
| `fastbin_chunk_read_failed` | 读取 fastbin 头/节点失败；该 bin 计数为部分结果。 | 否 |
| `tcache_cycle_detected` | tcache 链重复访问同一节点，说明链中有环。 | 否 |
| `tcache_limit_exceeded` | 单个线程的一条 tcache 链超过 65,535 个节点，只统计前 65,535 个。 | 否 |
| `tcache_chunk_read_failed` | 读取 tcache 头/节点失败；该 bin 为部分结果。 | 否 |
| `duplicate_tcache_entry` | 同一 chunk 出现在两个 tcache bin/线程里（double-free 迹象）。 | 否 |
| `chunk_read_failed` | 某 chunk 地址在 core 中没有文件内容支撑。 | 否 |
| `arena_limit_exceeded` | arena 数量超过 4,096，只列出前 4,096 个。 | 否 |
| `heap_walk_truncated` | 堆/链表遍历提前终止（损坏、越界或触及上限）；结果为部分数据。主 arena 遇到双围栏时，不再扫描后续区间的 chunk。 | 否 |
| `stats_inconsistent` | 完整遍历堆后，仍有 fastbin 节点未匹配到对应尺寸、标记为在用的块。 | 否 |
| `thread_tls_resolution_failed` | 某线程的 TLS 无法解析；其 tcache / arena 归属缺失。 | 否 |

*致命* problem 意味着分析不可信：`report` 以非零码退出，`check` 报告 `supported: false`。
非致命 problem 则给出一份可用的报告，只是把降级的部分标注出来。

fastbin 或 tcache 超限时，未遍历到的空闲块可能仍被计入 `allocated`。arena 数量超限时，
`arena_system_bytes` 和 `total_system_bytes` 为 `null`。

退出码：成功（含"带非致命 problem 恢复"）为 `0`；硬失败（core 坏、定位不到 libc、缺必需
符号）为非零。硬失败信息写 stderr；stdout 要么是一份完整的 JSON，要么为空。

如果 core 的 `NT_FILE` 记录超过 10 万条文件映射，`report` 会报错退出。

## 开发

```sh
cargo test          # 单元测试 + 集成测试
cargo clippy --all-targets
cargo fmt --check
```

单元测试用合成的内存布局驱动堆遍历；集成测试覆盖命令行行为和错误处理。

## 许可证

采用木兰宽松许可证第 2 版（Mulan Permissive Software License, Version 2，
[MulanPSL-2.0](LICENSE)）。
