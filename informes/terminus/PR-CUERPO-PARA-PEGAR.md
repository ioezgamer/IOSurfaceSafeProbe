Adds `device_profiles/iphone14,3-24a437.json` for a device/build pair that is not currently
covered. Every field is derived from the shipped kernelcache; **nothing downstream has been
executed on the device**, so the record is marked `offsets-verified`, with
`runtime_validated: false` and `templates_validated: false`.

Issues are disabled on this repository, so this is submitted as a pull request. Happy to be
told the pair is out of scope — in that case the KASLR data point below may still be useful on
its own.

## Why this pair may be tractable

`iPhone14,3` ships `com.apple.driver.AppleH11ANEInterface`, the same kext as `iPhone12,1`,
`iPhone12,3` and `iPhone12,8`, which are already `runtime-validated` here. The field semantics
and the HWX templates are presumably settled for that kext; what was missing for the A15 were
the addresses.

## Device and kernelcache

| | |
|---|---|
| Identifier | `iPhone14,3` (board `D64AP`, A15 / `T8110`) |
| Build | `24A437` |
| Kernel | `xnu-13432.2.10~2/RELEASE_ARM64_T8110` |
| IPSW | `iPhone14,3_27.0_24A437_Restore.ipsw` (Apple CDN) |
| Kernelcache SHA-256 | `742714192f267bf7fbfe3de8c5437b534d7f305bf87c8b77c4d1ad9dd7446385` |

## scratch_base

```
scratch_base = 0xfffffff00af21280   size 0x3000
```

Rule R3 — `traceRingCounter - 0x3000`, the trace-ring tail — the same geometry already shipped
for `ipad16,1-24B156` and `iphone19,4-24C65`, and supported by `krw.m:3234-3240`. The window
occupies ring slots 1792..2047.

The ring writer at `0xfffffff009a9bf0c` is the only code that references the window. It is
statically unreachable by three independent methods, each with a passing control:

| Method | Result | Control |
|---|---|---|
| Direct branches (`B`/`BL`, all readable segments) | 0 | `ml_static_mfree` at `0xfffffff00a3753cc` yields 12 |
| Chained-fixup pointers | 0 | 36 functions on the writer's own page are pointer targets |
| `ADRP`+`ADD` pairs forming its address | 0 | — |

The pointer sweep walks `LC_DYLD_CHAINED_FIXUPS` properly: 513305 slots, 125789 distinct
targets, `ptr_format` 8, base `0xfffffff007004000`.

**A method note that may be worth passing on.** Earlier sweeps in this project reported "zero
data pointers" for everything, because they searched for the literal VA or its low 32 bits. In
this kernelcache, pointers stored in data are ARM64E fixup chains: the word on disk carries the
offset relative to `0xfffffff007004000` in its low bits and the next link in bits 51-61. Without
decoding that, a sweep finds nothing, ever, for any address. Also,
`dyld_chained_starts_in_segment` begins with a `uint32 size`, not two `uint16`.

Candidates that were evaluated and rejected: `0xfffffff00ac90000` (`__PRELINK_INFO`, reclaimed),
`0xfffffff00aef0000` (FairPlayIOKit `__DATA,__common` — unreferenced statically, but the kext
reaches its globals through a runtime-indexed pointer table and slot `0xfffffff007f70598` covers
the window), the `__DATA` tail at `0xfffffff00adb9f38` (only `0x20c8`, and `__BOOTDATA` starts
immediately after), and `__KLDDATA` / `__BOOTDATA` themselves, which are returned to the
allocator by `OSKextRemoveKextBootstrap` and `arm_vm_prot_finalize` respectively.

One constraint that shaped the search: the five earlier sweeps only considered page-aligned
`0x3000` windows. `krw.m` does not require that — `krw.m:5143` checks 8-byte alignment only, and
this repository already ships unaligned bases at `target_profile.m:27` and `:497`.

## ANE fields

| Field | Value | Source |
|---|---|---|
| `hwx_cpu_subtype` | 5 | `mov w8,#5` / `str w8,[x20,#0x88]` at `0xfffffff008a1ba1c` |
| `read_sink_planes` | 237, 238 | plane derivation, same frame walk as the H11 profiles |
| `read_context_planes` | 251, 252 | same |
| `write_sink_planes` | 93, 94 | same |
| `read_post_object_link_offset` | `0x2710` | 47 instructions use `[x19,#0x2710]` |

The kext validates `cpusubtype` by exact equality (`validateCpuSubtype` at
`0xfffffff00894be98`, error `0xe00002d1`). Since `krw.m:1194-1201` rewrites template offset 8 to
the profile value, the generic cpusubtype-7 templates are correct here and no h14 template needs
building.

## KASLR on an A15

`sources/kaslr/` was vendored unmodified into a test app with this kernelcache bundled as a
resource. `kslide_resolve` **passed on the first run**, in 159 s of a 600 s budget, no crash and
no jetsam:

```
slide         = 0x0000000033528000
static base   = 0xFFFFFFF00700C000
runtime base  = 0xFFFFFFF03A534000
87 votes to 14 (6.21:1)
```

The slide is 16 KiB-aligned (slot 52554 of 2^18), and the static base matches the value read
independently from the IPSW load commands. This is the only part of the work that ran on the
device, and as far as I can tell it is the first A15 data point for the resolver.

## Collateral finding

Unrelated to this profile, so ignore if already known: the `iphone12,8-24A446` row at
`sources/krw/target_profile.m:331-343` lists planes 235/236/91/92 and
`readPostObjectLinkOffset` 0, but that build's binary gives 237/251/93 with the envelope at
`+0x2718`.

## What is not established

- `scratch_base` has never been validated on hardware. It is a static derivation.
- `templates_validated` is false; the HWX templates have never run on an A15.
- The static analysis cannot exclude a pointer computed at runtime. The module's hook slots at
  `0xfffffff00af07958` and `0x960` are zerofill and only ever read, but the ring writer is the
  target of a signed indirect call, so its emission rate cannot be bounded statically.

The device is staying on `24A437` rather than updating, so it remains available for testing this
pair. I can provide the extracted kernelcache, the verification scripts, or the full device log
from the KASLR run.

🤖 Generated with [Claude Code](https://claude.com/claude-code)

https://claude.ai/code/session_01H16kY2Yz2XemKwfgUyg6Ze
