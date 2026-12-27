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

## What I can provide

- The full device log of the run above.
- The extracted kernelcache, or the exact IPSW URL and byte ranges to reproduce the extraction.
- Any further static measurement from this kernelcache that would be useful.
- Re-runs on the device: it is on `24A437` and I am keeping it there rather than updating, so it
  stays available for testing this pair.

Happy to be told this pair is out of scope — in that case I hope the A15 KASLR data point is
useful on its own. Please disregard the earlier `kern.uuid` note: as corrected above, that sysctl
is not readable here and the comparison it described was never carried out.
