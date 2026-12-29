# Device support request: iPhone 13 Pro Max (`iPhone14,3`), iOS 27.0 (`24A437`)

I would like to ask whether you would consider adding this device/build pair, and to hand over
everything I have already measured so that the request costs you as little time as possible.

I am aware support is tied to an exact device and build, and that `device_profiles/readme.md`
says kernel addresses, ANE geometry and build metadata are never transferred between rows. I am
not asking for anything to be copied — only for this pair to be considered, with the groundwork
below.

I also have one piece of data you may want regardless of whether you take the request: **your
KASLR resolver has now run successfully on an A15, which is not a generation in your tested
list.** Details at the end, including one correction to a comment in `kaslr_slide.c`.

---

## Why this pair may be more tractable than it looks

`iPhone14,3` ships **`com.apple.driver.AppleH11ANEInterface`** — the same kext as
`iPhone12,1`, `iPhone12,3` and `iPhone12,8`, which are already `runtime-validated` in
`device_profiles/`. So the H11 field semantics and HWX templates are presumably already settled
for this kext; what is missing for the A15 would be the addresses rather than the structure.

I may be wrong about how much that helps — you would know far better than I do. I mention it
only because it was not obvious to me at first either: I had assumed H11 meant A15 specifically.

---

## Device

| | |
|---|---|
| Model | iPhone 13 Pro Max |
| Identifier | `iPhone14,3` |
| Board | `D64AP` |
| SoC | A15 (`T8110`) |
| iOS | 27.0 |
| Build | `24A437` |
| Kernel | `Darwin Kernel Version 27.0.0: Thu Aug 13 21:40:46 PDT 2026; root:xnu-13432.2.10~2/RELEASE_ARM64_T8110` |
| Kernel UUID | `DC15DBFE-CEAA-3968-BF5F-C5B5C3587577` |

**Correction (27 Dec).** An earlier version of this document said the UUID "was read from
`kern.uuid` on the device and matches the kernelcache extracted from the IPSW". That was wrong,
and it overstated a check that was never performed. `kern.uuid` is **not readable** from an app
sandbox on this build: the device reports it as unavailable, which the app's own Kernel tab now
states. The UUID above is the `LC_UUID` of the kernelcache **extracted from the IPSW**, not a
value read from the running kernel.

What is actually established is weaker, and is stated here as such: the running build identifier
(`24A437`) matches the IPSW the kernelcache was taken from, and the static kernel base measured
from that kernelcache's load commands (`0xFFFFFFF00700C000`) matches the base the resolver
recovered on the device. Those two checks hold. The UUID-to-running-kernel comparison does not,
because the input for it cannot be read.

## Kernelcache

Extracted from `iPhone14,3_27.0_24A437_Restore.ipsw` (Apple CDN), IM4P unwrapped, LZFSE decoded.

| | |
|---|---|
| Decompressed size | 67,108,864 bytes |
| sha256 | `742714192f267bf7fbfe3de8c5437b534d7f305bf87c8b77c4d1ad9dd7446385` |
| LZFSE payload sha256 | `ccd5eccea4338058919adebe8601ea4af39155612b546979890ddf54b9a755e7` |
| Format | Mach-O FILESET, arm64e, 264 load commands, 251 fileset entries |

## What `tools/target_profile.py` already derives for this pair

Run as `tools/target_profile.py --machine iPhone14,3 --build 24A437 <kernelcache>`:

```json
{
  "addresses": {
    "host_vm_info64_control_base": "0xfffffff00acec0f0",
    "host_vm_info64_data_base": "0xfffffff00ad7a650",
    "host_vm_info64_size": "0x1a0",
    "image_size": "0x3f40000",
    "static_kernel_base": "0xfffffff00700c000",
    "text_exec_base": "0xfffffff00a1ac000",
    "text_exec_probe_size": "0x100000",
    "trace_ring_base": "0xfffffff00af0c280",
    "trace_ring_counter": "0xfffffff00af24280"
  },
  "ane_interface": "com.apple.driver.AppleH11ANEInterface",
  "build": "24A437",
  "evidence": {
    "graphics_data_base": "0xfffffff00af07858",
    "graphics_data_size": "0x1ca48",
    "host_stats_signature": "0xfffffff00a1f4a48",
    "host_stats_variant": "umull",
    "trace_counter_offset": "0x1ca28",
    "trace_ring_offset": "0x4a28"
  },
  "kernel_sha256": "742714192f267bf7fbfe3de8c5437b534d7f305bf87c8b77c4d1ad9dd7446385",
  "machine": "iPhone14,3",
  "schema": 1,
  "status": "candidate",
  "templates_validated": false
}
```

`static_kernel_base` is additionally **confirmed against the running device** (see KASLR section).

## ANE kext geometry — `AppleH11ANEInterface`, `24A437`

Fileset entry at vmaddr `0xfffffff007440260`, fileoff `0x43c260`.

| Segment | vmaddr | vmsize | fileoff |
|---|---|---|---|
| `__TEXT` | `0xfffffff007440260` | `0x4c6f4` | `0x43c260` |
| `__TEXT_EXEC` | `0xfffffff0089091b0` | `0x14b128` | `0x19051b0` |
| `__DATA` | `0xfffffff00ae1d600` | `0x64c8` | `0x3e19600` |
| `__DATA_CONST` | `0xfffffff007db62e8` | `0x1fd38` | `0xdb22e8` |
| `__LINKEDIT` | `0xfffffff00af98000` | `0x66661` | `0x3f94000` |

## The plane-ID site in this build

The HWX property dispatch compares `w23` (property ID) against the property table. There is
**exactly one** `cmp w, #0x581` in the whole kext:

```
0xfffffff008a42954   cmp   w23, #0x581
0xfffffff008a42958   b.eq  0xfffffff008a42aa4
```

Handler:

```
0xfffffff008a42aa4   cbz   w19, 0xfffffff008a431ec
0xfffffff008a42aa8   str   w22, [x26, #0x84]
0xfffffff008a42aac   b     0xfffffff008a4361c
```

`w22` is the attacker-controlled value, stored unchecked. For what it is worth, `ldr wN, [xM, #0x84]`
occurs 223 times in this kext, so the consumer is not findable by pattern matching alone — I did
not attempt the dataflow work to pin it.

## The 27.3 fix, for reference

In case it is useful for your own version notes. Compared `24A437` against `24C69`
(27.3, `xnu-13432.62.1~10`, kernelcache sha256
`e0572d25b8eae3e2a90bd83655b6935dd5362170e487e2a4839e1019b3d3f428`).

The fix is two instructions in front of the same store:

```
0xfffffff008a71d20   lsr   x8, x23, #34
0xfffffff008a71d24   cbnz  x8, 0xfffffff008a72adc   ; reject
0xfffffff008a71d28   cbz   w19, 0xfffffff008a726f4
0xfffffff008a71d2c   str   w22, [x26, #0x84]
```

The check is on `x23`, not on the value, which is not obvious until you see that the command
iterator returns both packed in one 64-bit word:

```
0xfffffff008a71978   bl    0xfffffff008a6f06c
0xfffffff008a7197c   mov   x23, x0            ; property ID in bits 0-31
0xfffffff008a71980   lsr   x22, x0, #0x20     ; value in bits 32-63
```

So `x23 >> 34 != 0` is exactly `value > 3`. The reject target logs
`"%s: plane id %u out of range"` from
`ZinRtDeserializeUtil::HandleOperationCommand(...)`, and **exactly one branch in the whole kext
reaches that target** — the new `cbnz` — checked by sweeping all `b`/`bl`/`b.cond`/`cbz`/`cbnz`
in `__TEXT_EXEC`.

---

## Your KASLR resolver on an A15 — new data

I vendored `sources/kaslr/` unmodified into a test app, bundled this kernelcache as a resource,
and called `kslide_resolve` on the device. **It passed on the first run**, in 159 s of a 600 s
budget, no crash and no jetsam:

```
slide         = 0x0000000033528000
static base   = 0xFFFFFFF00700C000
runtime base  = 0xFFFFFFF03A534000
```

Supporting figures from the run:

```
com.apple.kernel DC15DBFE-CEAA-3968-BF5F-C5B5C3587577 (kern.uuid),
  727767 candidate return addresses
[1] LZFSE stream: one "bvxn" block for 698 bytes, last 22 bytes dropped -> 42 bytes
[2] .../tmp//lzfse_short_block.19181: uncompressed_size=65536, type 11,
    UF_COMPRESSED, mapped shared
[*] tick source: getloadavg
[*] memory: 5639 MB RAM, 3960 MB available to this app before jetsam
[*] groom: 140.62s: 800 stacks parked for 16 ms, 3632 MB held
142.0s 1701142 reads 5493361 pages 339 with a frame chain
  best 0x33528000, 87 votes to 14 (1 ticks, 1 parks)
```

Checks I ran on the result:

- `0xFFFFFFF00700C000 + 0x33528000 == 0xFFFFFFF03A534000`
- `slide % 0x4000 == 0` (16 KiB granule), slot 52554 of 2^18
- 87:14 = 6.21:1 against the `v1 >= 2*v2` criterion, and 87 >= `MIN_VOTES`
- `static_kernel_base` matches the value read independently from the IPSW load commands

### Note: an earlier draft claimed a defect here. It was wrong.

A previous version said `kern.uuid` reads fine on iOS 27.0 / A15, contradicting the comment at
`kaslr_slide.c:258-260`. That was our misreading: the UUID printed by the run is `kc_uuid` at
line 788, parsed from com.apple.kernel's `LC_UUID` inside the kernelcache file, not from the
sysctl. Reading `sysctlbyname("kern.uuid", ...)` directly from an app on this device and build
fails, exactly as the comment says. The run validated through the `kern.version` fallback, as
designed. No correction is needed.

### The LZFSE disclosure is still open on 27.0 / A15

The `[2]` line shows the trigger mounting without incident, so the libcompression + decmpfs
disclosure works on this pair.

---

## Update (27 Dec): scratch_base derived — 14 of 14 fields now complete

Since the initial submission above, I continued measuring this kernelcache and have now derived
all 14 fields that `tools/target_profile.py` targets. The profile status is
**14-of-14-derived, NOT YET VALIDATED ON DEVICE**. What follows is the new work.

### scratch_base = `0xfffffff00af21280`, size `0x3000`

This is the **Rule R3** candidate: the tail of the graphics trace ring, registers 1792..2047.
The same geometric pattern already ships for `ipad16,1-24B156` (`target_profile.m:27`,
`scratchBase = 0xfffffff00b583790`) and `iphone19,4-24C65` (`target_profile.m:497`,
`scratchBase = 0xfffffe000ba47690`).

The trace ring spans `[0xfffffff00af0c280, 0xfffffff00af24280)` (counter at `0xfffffff00af24280`).
Each register is `0x30` bytes, 2048 registers total (`0x18000`). The scratch window occupies the
last 256 registers (1792..2047), from `0xfffffff00af21280` to `0xfffffff00af24280`. The end of
scratch coincides exactly with `traceRingCounter`.

**The ring writer is unreachable.** The function at `0xfffffff009a9bf0c` is the sole writer:
it performs `fetch-add` on the counter at `0xfffffff00af24280`, masks with `0x7ff` (2048 slots),
multiplies by `0x30`, adds the base `0xfffffff00af0c280`, and stores via `str q0, [x22]`.

Three independent reachability checks, each validated against a known-reachable control:

| Method | Ring writer (`0xfffffff009a9bf0c`) | Control: `ml_static_mfree` (`0xfffffff00a3753cc`) |
|---|---|---|
| Direct branches (`BL`/`B`) | **0** | 8 `BL` + 4 `B` = 12 |
| Chained-fixup pointer targets | **0** of 125,789 distinct targets (513,305 slots, ptr_format 8) | Present |
| `ADRP`+`ADD` pairs | **0** | N/A (not checked; branches suffice) |

Additional pointer control: on the writer's own page, **36 functions** are chained-fixup pointer
targets. The method finds pointers to functions on that page; it finds none to the writer.

**Open question.** The ring writer is a destination of a PAC-signed indirect call. The emission
rate of trace records cannot be bounded statically, because the caller is unknown. What can be
said is that no static path reaches the writer, and the slot mask (`0x7ff`) means the writer
cycles through all 2048 registers before revisiting register 1792 — a full cycle requires 1792
prior writes.

### ANE field derivations

Five additional fields derived from disassembly of `AppleH11ANEInterface` in this kernelcache:

| Field | Value | Evidence |
|---|---|---|
| `hwxCPUSubtype` | **5** | `mov w8, #5` / `str w8, [x20, #0x88]` at `0xfffffff008a1ba1c`. The kext validates with exact equality at `validateCpuSubtype` (`0xfffffff00894be98`), error `0xe00002d1`. |
| `readSinkLowPlane` | **237** | Derived from inner frame `SP+0xd0+0x2c+plane*4`; cross inner frame `0x2b0` to consumer saved `x26` at outer `SP+0x200` and `x19` at outer `SP+0x238`. |
| `readSinkHighPlane` | **238** | Same derivation, next plane. |
| `writeLowPlane` | **93** | Same method applied to the write consumer at `0xfffffff00895412c`. |
| `writeHighPlane` | **94** | Next plane from write consumer. |
| `readPostObjectLinkOffset` | **`0x2710`** | 47 instructions in the kext's `__TEXT_EXEC` use `str`/`ldr [x19, #0x2710]`. The object base is `x19` = `scratchBase`. |

Additionally measured but placed in evidence (not direct profile fields):
- `readContextPlanes`: [251, 252]
- `writeContextPlanes`: [93, 94] (same as sink for writes in this kext)

### HWX templates

The generic templates (CPU subtype 7) are correct for this device:

- `read_template.hwx` (65536 bytes)
- `zero_template.hwx`
- `write_max_template.hwx`
- `write_exact6_template.hwx`

There is **no H14-specific template to build**. The kext validates `cpuSubtype` with exact
equality, but `krw.m:1194-1201` rewrites offset 8 of the template to the profile's
`hwxCPUSubtype` value (5) before submission. This is the same mechanism used by all existing
profiles that pair generic templates with a device-specific subtype. The condition at
`krw.m:1189` enforces this path.

### Profile summary — 14 of 14 fields

The complete set of derived fields, combining the 9 from `target_profile.py` with the 5 new
ones:

| # | Field | Value | Source |
|---|---|---|---|
| 1 | `staticKernelBase` | `0xfffffff00700c000` | Kernelcache `LC_SEGMENT_64` load commands; confirmed on device via KASLR |
| 2 | `imageSize` | `0x3f40000` | Kernelcache `__LINKEDIT` end − base |
| 3 | `traceRingBase` | `0xfffffff00af0c280` | `IOMobileGraphicsFamily` `__DATA` + offset `0x4a28` |
| 4 | `traceRingCounter` | `0xfffffff00af24280` | `traceRingBase` + `0x18000` (2048 × `0x30`) |
| 5 | `scratchBase` | `0xfffffff00af21280` | Rule R3: ring tail, registers 1792..2047; **not yet validated on device** |
| 6 | `scratchSize` | `0x3000` | 256 registers × `0x30` = `0x3000`; minimum enforced by kext immediates |
| 7 | `textExecBase` | `0xfffffff00a1ac000` | Kernelcache `__TEXT_EXEC` vmaddr |
| 8 | `textExecProbeSize` | `0x100000` | Standard probe window |
| 9 | `hostVMInfo64ControlBase` | `0xfffffff00acec0f0` | `host_statistics64` control structure |
| 10 | `hostVMInfo64DataBase` | `0xfffffff00ad7a650` | `host_statistics64` data backing |
| 11 | `hostVMInfo64Size` | `0x1a0` | Structure size |
| 12 | `hwxCPUSubtype` | `5` | Kext disassembly at `0xfffffff008a1ba1c` |
| 13 | `readSinkLowPlane` / `readSinkHighPlane` | `237` / `238` | Plane-ID derivation from kext frame analysis |
| 14 | `readPostObjectLinkOffset` | `0x2710` | 47 instruction witnesses in kext `__TEXT_EXEC` |

**Status: derived, NOT validated on hardware.** The staging validator app (see below) confirms
that gates 14 and 15 of `krw.m:1490-1507` pass with the live slide, but the read engine has not
been run.

### Alignment note

The five previous scratch_base sweeps restricted candidates to `0x4000`-aligned (page-aligned)
windows. This was an error: `krw.m:5143` checks only 8-byte alignment
(`(scratchAddress & 7) != 0`), and two shipped profiles use unaligned bases
(`target_profile.m:27` = `0xfffffff00b583790`, `target_profile.m:497` =
`0xfffffe000ba47690`). The constraint was self-imposed and invisible to us until we re-read the
validation code.

### The `0x3000` cannot shrink

The offsets `+0x2710`, `+0x2718`, and `+0x2748` are **immediates** in the kext's `__TEXT_EXEC`
(47, 7, and 3 instructions respectively). The forged object's base is `scratchBase`; these
displacements are absolute and not relocatable. Additionally, `krw.m` places forged objects at
fixed offsets: `kExactFakeProcedureOffset` = `0x2b38`, `kExactFakeContextOffset` = `0x2d30`,
`kExactScratchEndOffset` = `0x2fe8` (12,264 bytes). With `0x2000` (8,192) available, the object
does not fit. No template regeneration changes this.

### Candidates evaluated and discarded

| Candidate | Region | Reason for discard |
|---|---|---|
| `0xfffffff00ac90000` | Last page of `__PRELINK_INFO` | **Reclaimed.** The kernel returns `__PRELINK_INFO` to the allocator after boot. Writing here corrupts whatever the allocator placed on top. |
| `0xfffffff00aef0000` | `FairPlayIOKit` `__DATA,__common` tail | **Runtime-indexed pointer table.** Appears reference-free statically, but the kext reaches its globals via an indexed table: slot `0xfffffff007f70598` holds `&0xfffffff00aeefac4`, and `0xaeefac4 + 0x6804 = 0xaef62c8`, which falls inside the candidate window. |
| `0xfffffff00adb9f38` | Tail of aggregate `__DATA` | **Too small.** Only `0x20c8` bytes (8,392); `0x3000` required. `__BOOTDATA` begins immediately after at `0xfffffff00adbc000`. |
| `0xfffffff00ace0000` | `__KLDDATA` | **Reclaimed** by `OSKextRemoveKextBootstrap` at `0xfffffff00a8976ac`. |
| `0xfffffff00adbc000` | `__BOOTDATA` | **Reclaimed** by `arm_vm_prot_finalize` tail call at `0xfffffff00a36849c`. |

The unaligned sweep (all 8-byte-aligned windows of `0x3000` in the writable range) returned an
honest zero outside the trace ring: 37 spans of `0x2758`+ bytes at zero without static
references, 9 in prohibited segments, and of the remaining 28, all 28 terminate at distance 0
from a reference — the signature of a live object's interior, not dead space.

### Collateral finding: possible discrepancy in `iphone12,8-24A446`

The row at `target_profile.m:331-343` for `iphone12,8-24A446` lists planes `235`/`236`/`91`/`92`
and `readPostObjectLinkOffset = 0`. Disassembly of that build's `AppleH11ANEInterface` yields
planes `237`/`251`/`93` and envelope at `+0x2718`. This may warrant review — it does not affect
the `iPhone14,3` profile.

### Verification scripts

Two scripts used for the derivation above are included in the repository at
`informes/terminus/`:

- **`escritor.py`** — `LC_DYLD_CHAINED_FIXUPS` walker. Decodes ARM64E kernel chained fixups
  (ptr_format 8, `dyld_chained_starts_in_segment` with leading `uint32 size`). Enumerates all
  513,305 pointer slots and 125,789 distinct targets. Used to verify that no chained pointer
  reaches the ring writer.

- **`ramas.py`** — Direct branch (`BL`/`B`) and `ADRP`+`ADD` scanner. Sweeps all readable
  segments for branches to a given address and for `ADRP`+`ADD` pairs that form it. Used to
  verify 0/0/0 reachability of the ring writer, with `ml_static_mfree` as a passing control
  (8 `BL` + 4 `B` = 12).

### Staging validator (Piece 1) — runs on device

The app now includes a **profile staging validator** (`kaslr/perfil_staging.c`) that replicates
gates 14 and 15 of `krw.m:1490-1507` in pure arithmetic over the 14 derived profile fields plus
the live KASLR slide. It does **not** trigger the ANE bug, does **not** touch the kernel, and
does **not** read kernel memory. It answers exactly one question: "do the derived addresses pass
the same validation that `krw_init` would run?"

Result on device with slide `0x33528000`: **Gate 14 PASS, Gate 15 PASS.**

- `scratchRuntime` = `0xfffffff03e449280` (canonical, 8-byte aligned)
- `staticScratchEnd` = `0xfffffff00af24280` ≤ `staticTop` = `0xfffffff00af4c000`
- `traceRingBase` < `traceRingCounter` within `[staticKernelBase, staticKernelBase + imageSize)`

This confirms the arithmetic is consistent. It does **not** confirm that `scratchBase` points to
writable, dead memory at runtime — that requires the actual read engine.

---

## What I can provide

- **14 of 14 derived profile fields**, with derivation method and evidence for each (this document
  and `informes/terminus/iphone14,3-24a437.json`).
- **scratch_base derivation** with the full reachability analysis of the trace-ring writer
  (3 methods, each with a passing control).
- **Verification scripts** (`escritor.py`, `ramas.py`) that reproduce the chained-fixup and
  branch analyses independently.
- **The staging validator app** (IPA) that runs gates 14/15 on device with the live slide.
- The full device log of the KASLR run.
- The extracted kernelcache, or the exact IPSW URL and byte ranges to reproduce the extraction.
- Any further static measurement from this kernelcache that would be useful.
- Re-runs on the device: it is on `24A437` and I am keeping it there rather than updating, so it
  stays available for testing this pair.

- The full device log of the run above.
- The extracted kernelcache, or the exact IPSW URL and byte ranges to reproduce the extraction.
- Any further static measurement from this kernelcache that would be useful.
- Re-runs on the device: it is on `24A437` and I am keeping it there rather than updating, so it
  stays available for testing this pair.

Happy to be told this pair is out of scope — in that case I hope the A15 KASLR data point and
the collateral `iphone12,8-24A446` plane discrepancy are useful on their own. What I cannot do
from my end is validate `scratchBase` on hardware: the device is not restorable (no computer
available, model not in Apple's wireless-restore list), so the first real ANE touch must happen
on a device that can be recovered. That is the one step I am asking for help with.
