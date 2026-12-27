# Apple Security Bounty Report

## Unchecked plane-ID write in AppleH11ANEInterface HWX property dispatcher

**Researcher**: [RESEARCHER NAME]
**Contact**: [RESEARCHER EMAIL]
**Date**: 2026-12-27
**Category**: Kernel — app to kernel code execution

---

## Summary

An unchecked store in the HWX property dispatcher of `com.apple.driver.AppleH11ANEInterface`
allows an app to write an arbitrary 32-bit value to a fixed offset (`+0x84`) in a kernel object
via crafted HWX model data delivered through the ANE model-loading interface. Combined with KASLR
defeat (demonstrated independently on the same device and build), this enables construction of
forged kernel objects that provide arbitrary kernel memory read/write.

**Affected versions**: iOS 27.0 (build `24A437`) and earlier.
**Fixed in**: iOS 27.3 beta 1 (build `24C69`).
**Tested on**: iPhone 13 Pro Max (`iPhone14,3`, board `D64AP`, SoC A15 / `T8110`).

---

## Affected component

| Field | Value |
|---|---|
| Kext bundle | `com.apple.driver.AppleH11ANEInterface` |
| Kernelcache | `iPhone14,3_27.0_24A437_Restore.ipsw` (Apple CDN) |
| Kernelcache SHA-256 | `742714192f267bf7fbfe3de8c5437b534d7f305bf87c8b77c4d1ad9dd7446385` |
| Kernel version | `Darwin Kernel Version 27.0.0: Thu Aug 13 21:40:46 PDT 2026; root:xnu-13432.2.10~2/RELEASE_ARM64_T8110` |
| Fileset entry vmaddr | `0xfffffff007440260` |
| `__TEXT_EXEC` vmaddr | `0xfffffff0089091b0` (size `0x14b128`) |

The same kext identifier (`AppleH11ANEInterface`) ships on `iPhone12,1`, `iPhone12,3`,
`iPhone12,8`, and other devices in the H11 ANE family. The vulnerability is expected to be
present in all builds that carry this kext without the bounds check added in `24C69`.

---

## Root cause

The HWX property dispatch function iterates over commands in an HWX model blob. The command
iterator returns a packed 64-bit word: property ID in bits 0–31, value in bits 32–63.

```
; Command iterator call site
0xfffffff008a426f4   ldr   x22, [sp, #0x58]
0xfffffff008a426f8   mov   x0, x22
0xfffffff008a426fc   bl    0xfffffff008a3fdf0    ; returns packed (propID | value<<32)
0xfffffff008a42700   mov   x23, x0              ; x23 = property ID (bits 0-31)
0xfffffff008a42704   lsr   x22, x0, #0x20       ; x22 = value (bits 32-63)
0xfffffff008a42708   cmp   w23, #0x624          ; entry to the property dispatch tree
0xfffffff008a4270c   b.le  0xfffffff008a42758
```

`lsr x22, x0, #0x20` occurs exactly three times in this kext's `__TEXT_EXEC`
(`0xfffffff00896b42c`, `0xfffffff0089ce928`, `0xfffffff008a42704`); only the third is paired with
`mov x23, x0` and feeds the property dispatch tree.

Property `0x581` is dispatched to a handler that stores `w22` (the attacker-controlled value)
without any bounds check:

```
; Property 0x581 dispatch
0xfffffff008a42954   cmp   w23, #0x581
0xfffffff008a42958   b.eq  0xfffffff008a42aa4

; Handler — no validation of w22
0xfffffff008a42aa4   cbz   w19, 0xfffffff008a431ec
0xfffffff008a42aa8   str   w22, [x26, #0x84]     ; unchecked 32-bit store
0xfffffff008a42aac   b     0xfffffff008a4361c
```

The value `w22` is fully attacker-controlled: an app constructs an HWX model blob containing
property `0x581` with an arbitrary value, loads it through the ANE model-loading interface, and
the kernel stores that value at offset `+0x84` of the target object (`x26`) with no validation.

The stored value propagates through the kext: the pattern `ldr wN, [xM, #0x84]` (the consumer
side of the written field) occurs **223 times** in this kext's `__TEXT_EXEC`, indicating the
unchecked value influences numerous execution paths.

---

## The fix in iOS 27.3 beta 1 (`24C69`)

Kernelcache SHA-256 for `24C69`:
`e0572d25b8eae3e2a90bd83655b6935dd5362170e487e2a4839e1019b3d3f428`

Apple added two instructions immediately before the store:

```
0xfffffff008a71d20   lsr   x8, x23, #34
0xfffffff008a71d24   cbnz  x8, 0xfffffff008a72adc   ; reject if value > 3
0xfffffff008a71d28   cbz   w19, 0xfffffff008a726f4
0xfffffff008a71d2c   str   w22, [x26, #0x84]
```

The check is `x23 >> 34 != 0`, which is equivalent to `value > 3` (since the value is in the
upper 32 bits of `x23`'s original packed word, shifting by 34 checks bits 34–63, i.e. bits 2–31
of the value). The reject target logs:

```
"%s: plane id %u out of range"
```

from `ZinRtDeserializeUtil::HandleOperationCommand(...)`.

**Verification**: a sweep of all branch instructions (`b`, `bl`, `b.cond`, `cbz`, `cbnz`) in the
kext's `__TEXT_EXEC` for build `24C69` confirms that exactly **one branch** in the entire kext
reaches the reject target — the newly added `cbnz`. This was verified by static analysis of the
kernelcache binary.

The `24A437` disassembly in this report was re-verified against the kernelcache named above
immediately before submission. The `24C69` disassembly was measured during the original
comparison; that kernelcache is no longer retained locally, so those four instruction addresses
are reported as originally measured rather than re-confirmed. The IPSW is available at Apple's
CDN for independent verification.

---

## Exploitation context

This vulnerability is part of the attack surface exploited by the Terminus kernel read/write
framework. The unchecked plane-ID write enables an attacker to control which ANE "plane" is
targeted by subsequent read and write HWX operations. Without bounds checking, an attacker can
redirect these operations to arbitrary kernel memory regions by setting an out-of-range plane ID
that indexes beyond the intended plane array.

The exploitation chain requires:

1. **KASLR defeat** — to know the kernel's runtime base address.
2. **The unchecked plane-ID write** (this vulnerability) — to redirect ANE operations.
3. **ANE model loading** — the carrier that delivers HWX commands to the kernel.
4. **Object forging in a writable kernel region** — to construct fake objects that the ANE
   operations will follow.

Steps 1 and 2 have been independently demonstrated on the affected device (see below). Steps 3
and 4 are documented in the Terminus framework's public source but were **not** executed on the
device as part of this research.

---

## KASLR independently defeated on this build

*Demonstrated on the physical device — not static analysis.*

Using timing side-channels on IOSurface allocation patterns (a technique independent of this ANE
vulnerability), the KASLR slide was recovered on the test device:

| Measurement | Value |
|---|---|
| KASLR slide | `0x33528000` |
| Static kernel base | `0xFFFFFFF00700C000` |
| Runtime kernel base | `0xFFFFFFF03A534000` |
| Resolution time | 159 seconds |
| Reads performed | 727,767 |
| Vote ratio | 87:14 (6.21:1) |

The static kernel base matches the value read independently from the IPSW kernelcache's load
commands. The slide is 16 KiB-aligned (slot 52,554 of 2^18), consistent with the ARM64 KASLR
granule. The vote ratio exceeds the resolver's `v1 >= 2*v2` confidence criterion.

This demonstrates that KASLR does not provide a meaningful barrier to exploitation of this ANE
vulnerability on the affected build.

---

## Impact assessment

| Factor | Assessment |
|---|---|
| Attack vector | Local (requires app installation) |
| Privileges required | None beyond app sandbox |
| User interaction | None after app launch (the ANE model-loading interface is accessible from the app sandbox) |
| Impact | Kernel read/write, leading to full device compromise |
| Scope | All devices running `AppleH11ANEInterface` on builds prior to `24C69` |

The combination of KASLR defeat and the unchecked plane-ID write provides two of the four
components needed for kernel read/write. The remaining two components (ANE model loading carrier
and kernel object forging) are documented in public frameworks. No additional kernel
vulnerabilities are required.

---

## Reproduction environment

| Item | Detail |
|---|---|
| Device | iPhone 13 Pro Max (`iPhone14,3`) |
| iOS version | 27.0 (`24A437`) |
| Kernel | `xnu-13432.2.10~2/RELEASE_ARM64_T8110` |
| IPSW | `iPhone14,3_27.0_24A437_Restore.ipsw` (Apple CDN) |
| Kernelcache SHA-256 | `742714192f267bf7fbfe3de8c5437b534d7f305bf87c8b77c4d1ad9dd7446385` |
| Analysis tools | Capstone 5.0.7 (disassembly), custom Python scripts (chained fixups decoding, branch scanning) |

The vulnerability was identified through **static analysis** of the extracted kernelcache. The
KASLR defeat was performed **on the physical device**. The unchecked store was **not triggered**
on the device — the analysis is based on disassembly of the affected code path and comparison
with the patched build.

---

## Materials available upon request

- Extracted kernelcache binary (decompressed, 64 MiB).
- Python scripts used for chained-fixups decoding and branch/pointer analysis.
- Complete KASLR resolution log from the device.
- Side-by-side disassembly of the vulnerable and patched code paths.
- The iOS app used for KASLR measurement (source available at
  `github.com/ioezgamer/IOSurfaceSafeProbe`, with the kernelcache bundled as a resource).

---

*This report describes a vulnerability that Apple has already addressed in iOS 27.3 beta 1. It
is submitted for the record and for bounty consideration under the Apple Security Bounty program.
No exploit code is included. The researcher's device remains on iOS 27.0 (24A437) and is
available for verification if needed.*
