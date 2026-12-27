# Contenido para el formulario de security.apple.com

Campo por campo. Copiá y pegá cada bloque en su casilla.

---

## 1. Affected platform

**Apple Devices and Software** (ya lo tenés seleccionado)

---

## 2. Affected area

En el grupo **Kernel**, elegí **Kexts**.

El fallo está en `com.apple.driver.AppleH11ANEInterface`, que es una extensión de kernel.
No es XNU (ese es el núcleo en sí) ni Graphics (eso es GPU; el ANE es el motor neuronal).

---

## 3. Title

```
Unchecked plane-ID write in AppleH11ANEInterface HWX property dispatcher (property 0x581)
```

---

## 4. What is required to reproduce this issue?

**Si el tope aquí también es 1000**, usá esta (547 caracteres):

```
An iPhone 13 Pro Max (iPhone14,3) running iOS 27.0 (build 24A437), or alternatively the kernelcache extracted from iPhone14,3_27.0_24A437_Restore.ipsw (Apple CDN) and an arm64 disassembler.

This finding is the result of static analysis of the shipped kernelcache. The unchecked store was NOT triggered on the device; the report documents the code path and its comparison against the patched build 24C69, where Apple has already added the missing bounds check.

Kernelcache SHA-256: 742714192f267bf7fbfe3de8c5437b534d7f305bf87c8b77c4d1ad9dd7446385
```

Si aprieta más, las versiones cortas:

Corta (93 caracteres):

```
iPhone14,3 on iOS 27.0 (24A437), or its kernelcache from the IPSW plus an arm64 disassembler.
```

Media (178 caracteres):

```
iPhone14,3 on iOS 27.0 (24A437), or the kernelcache from iPhone14,3_27.0_24A437_Restore.ipsw and an arm64 disassembler. Static analysis only; the store was not triggered on device.
```

La aclaración completa sobre el análisis estático ya está dentro del Detailed description,
así que no se pierde información al usar la versión corta.

---

## 5. Detailed description

```
# Summary

The HWX property dispatcher in com.apple.driver.AppleH11ANEInterface stores an
attacker-controlled 32-bit value at offset +0x84 of a kernel object without any bounds check,
when processing property ID 0x581 (plane ID) from an HWX model blob.

Apple has already addressed this in iOS 27.3 beta 1 (24C69) by adding a range check that
rejects plane IDs greater than 3. This report documents the issue as it exists in iOS 27.0
(24A437) and confirms the fix, submitted for the record.

Affected component: com.apple.driver.AppleH11ANEInterface
Affected versions: iOS 27.0 (24A437) and earlier builds carrying this kext without the check
Fixed in: iOS 27.3 beta 1 (24C69)
Tested device: iPhone 13 Pro Max (iPhone14,3, board D64AP, SoC A15 / T8110)
Kernel: Darwin Kernel Version 27.0.0: xnu-13432.2.10~2/RELEASE_ARM64_T8110
Kernelcache SHA-256: 742714192f267bf7fbfe3de8c5437b534d7f305bf87c8b77c4d1ad9dd7446385

# Steps to reproduce

Static verification against the shipped kernelcache:

1. Download iPhone14,3_27.0_24A437_Restore.ipsw from Apple's CDN. Extract the kernelcache,
   unwrap the IM4P container and LZFSE-decode it. The decompressed image is 67,108,864 bytes
   with SHA-256 742714192f267bf7fbfe3de8c5437b534d7f305bf87c8b77c4d1ad9dd7446385.

2. Locate the AppleH11ANEInterface fileset entry at vmaddr 0xfffffff007440260. Its __TEXT_EXEC
   segment is at vmaddr 0xfffffff0089091b0, size 0x14b128.

3. Disassemble the property dispatch function. The command iterator call site is at
   0xfffffff008a426fc:

       0xfffffff008a426f4   ldr   x22, [sp, #0x58]
       0xfffffff008a426f8   mov   x0, x22
       0xfffffff008a426fc   bl    0xfffffff008a3fdf0    ; returns packed (propID | value<<32)
       0xfffffff008a42700   mov   x23, x0               ; x23 = property ID (bits 0-31)
       0xfffffff008a42704   lsr   x22, x0, #0x20        ; x22 = value  (bits 32-63)
       0xfffffff008a42708   cmp   w23, #0x624           ; entry to the dispatch tree
       0xfffffff008a4270c   b.le  0xfffffff008a42758

   Note: "lsr x22, xN, #0x20" occurs exactly three times in this kext's __TEXT_EXEC
   (0xfffffff00896b42c, 0xfffffff0089ce928, 0xfffffff008a42704). Only the third is paired with
   "mov x23, x0" and feeds the property dispatch tree.

4. Follow the dispatch tree to the comparison against property 0x581. There is exactly one
   "cmp w23, #0x581" in the entire kext:

       0xfffffff008a42954   cmp   w23, #0x581
       0xfffffff008a42958   b.eq  0xfffffff008a42aa4

5. Inspect the handler at the branch target:

       0xfffffff008a42aa4   cbz   w19, 0xfffffff008a431ec
       0xfffffff008a42aa8   str   w22, [x26, #0x84]     ; unchecked 32-bit store
       0xfffffff008a42aac   b     0xfffffff008a4361c

   w22 is written with no validation of its range.

6. For comparison, repeat on the 24C69 kernelcache
   (SHA-256 e0572d25b8eae3e2a90bd83655b6935dd5362170e487e2a4839e1019b3d3f428). The same store
   is now preceded by a range check:

       0xfffffff008a71d20   lsr   x8, x23, #34
       0xfffffff008a71d24   cbnz  x8, 0xfffffff008a72adc   ; reject
       0xfffffff008a71d28   cbz   w19, 0xfffffff008a726f4
       0xfffffff008a71d2c   str   w22, [x26, #0x84]

   Since x23 holds the full packed word and the value occupies bits 32-63, "x23 >> 34" is
   "value >> 2", so the check rejects any value greater than 3. The reject target logs
   "%s: plane id %u out of range" from ZinRtDeserializeUtil::HandleOperationCommand(...).
   A sweep of every branch instruction in the kext confirms this new cbnz is the only branch
   that reaches that target.

# Expected results

The property 0x581 handler should validate the plane ID before storing it, rejecting values
outside the valid plane range — which is what build 24C69 now does.

# Actual results

In 24A437 the value is stored unchecked at [x26, #0x84]. The stored field is subsequently read
back throughout the kext: the pattern "ldr wN, [xM, #0x84]" occurs 223 times in this kext's
__TEXT_EXEC, so the unvalidated plane ID influences numerous execution paths, including the
selection of which ANE plane subsequent read and write operations target.

# Additional context: KASLR is independently defeated on this build

Separately from this vulnerability, and demonstrated ON THE PHYSICAL DEVICE rather than
statically, the KASLR slide was recovered on the affected device using timing side-channels on
IOSurface allocation patterns:

    KASLR slide         0x33528000
    Static kernel base  0xFFFFFFF00700C000
    Runtime kernel base 0xFFFFFFF03A534000
    Resolution time     159 seconds
    Reads performed     727,767
    Vote ratio          87:14 (6.21:1)

The static kernel base matches the value read independently from the IPSW kernelcache load
commands, and the slide is 16 KiB-aligned (slot 52,554 of 2^18). This is included because it
bears on the practical exploitability of the ANE issue above: knowledge of the runtime kernel
base removes KASLR as a barrier.

# Scope note

The same kext identifier (AppleH11ANEInterface) ships on iPhone12,1, iPhone12,3, iPhone12,8 and
other devices in the H11 ANE family. The issue is expected on all builds carrying this kext
without the 24C69 bounds check, though only iPhone14,3 / 24A437 was examined here.

# Materials available on request

- The extracted kernelcache (decompressed, 64 MiB).
- Python scripts used for disassembly, chained-fixups decoding and branch sweeping.
- The complete KASLR resolution log from the device.
- Side-by-side disassembly of the vulnerable and patched code paths.
- The iOS app used for the KASLR measurement.

The device remains on iOS 27.0 (24A437) and is available for any further verification.
```

---

## 6. Proof of Concept

**Respondé: No.**

No tenés un PoC funcional — el fallo nunca se disparó en el aparato, el análisis es estático.
Marcar "Yes" sin adjuntar un exploit que funcione sería falso.

**Límite medido: 1000 caracteres.** Usá esta, que ocupa 978:

```
No functional proof of concept is attached. The issue was identified by static analysis of the shipped kernelcache and confirmed by differential analysis against the patched build 24C69, where Apple has already added the missing bounds check. The unchecked store was never triggered on the device.

The reason is practical, not technical: the only device available for this research is the researcher's personal iPhone 13 Pro Max, which is not restorable: there is no access to a computer, and this model is not covered by Apple's wireless restore. Triggering kernel memory corruption on it risks permanent loss of the device, so the work was deliberately stopped at static analysis.

What was demonstrated on the physical device is the KASLR defeat described in the report, which is an independent technique included as context on exploitability.

The researcher can assist with verification by any means that does not require triggering the fault on the only available device.
```

Alternativas más cortas, por si algún campo aprieta más:

- 95 caracteres: `Static analysis only; the only test device is non-restorable, so the fault was never triggered.`
- 182 caracteres: `Static analysis only, confirmed by diffing 24A437 against the patched 24C69. The sole test device is the researcher's personal, non-restorable iPhone, so the fault was never triggered.`

La explicación completa original (más larga que 1000, por si sirve en otro sitio):

```
No functional proof of concept is attached. This issue was identified through static analysis
of the shipped kernelcache and confirmed by differential analysis against the patched build
(24C69), where Apple has already added the missing bounds check. The unchecked store was never
triggered on the device.

The reason is practical rather than technical: the only device available for this research is
the researcher's personal iPhone 13 Pro Max, which is not restorable (no access to a computer,
and this model is not covered by Apple's wireless restore). Attempting to trigger a kernel
memory corruption on it risks permanent loss of the device, so the work was deliberately
stopped at static analysis.

What was demonstrated on the physical device is the KASLR defeat described above, which is a
separate technique and is included as supporting context on exploitability.

The researcher is willing to assist with verification by any means that does not require
triggering the fault on the only available device.
```

---

## 7. Credit Information

Ya lo tenés: **Ezequiel Amador**

---

## Antes de pulsar Submit — lo que conviene que sepas

**Es muy probable que no haya bounty.** Apple ya corrigió esto en 27.3 beta 1, lo que
normalmente significa que lo encontraron internamente antes de recibir tu reporte. El Apple
Security Bounty paga por hallazgos que Apple todavía no conocía. Un reporte de algo ya
corregido suele cerrarse como duplicado interno, sin recompensa y a veces sin crédito.

**Y Apple dice explícitamente que un PoC es necesario** para que un reporte sea "actionable"
para bounty. No lo tenés.

Eso no quiere decir que no valga la pena enviarlo. Vale por otras razones: queda registrado
como trabajo tuyo, el dato de KASLR en A15 es genuinamente nuevo, y si Apple no lo conocía
cambia el panorama entero. Pero andá con la expectativa correcta.
