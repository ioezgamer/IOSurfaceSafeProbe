Nice work on this one. I'm on the same machine but one build below you —
**iPhone14,3 / 24A437 (27.0)** — and I think the port is small.

Of the 43 fields in your `target_profile.m` entry, I count 32 as structural
(planes, `hwxCPUSubtype`, template names/sizes/SHA256, flavors, counts,
`exactBindVectorOffset`, capabilities). Same machine, same H11 ANE, so those
should carry across the build unchanged. That leaves 11 kernelcache addresses.

Terminus's own `tools/target_profile.py` already resolves 4 of those from my
24A437 kernelcache:

```
staticKernelBase    0xfffffff00700c000
traceRingBase       0xfffffff00af0c280
traceRingCounter    0xfffffff00af24280
textExecBase        0xfffffff00a1ac000
```

So the gap is 7: `scratchBase`, `hostVMInfo64Control/DataBase`,
`bulkReadControl/DataBase`, `bulkReadAckControl/DataBase`.

What I can bring:

- The exact 24A437 kernelcache, decompressed 67108864 bytes,
  sha256 `742714192f267bf7fbfe3de8c5437b534d7f305bf87c8b77c4d1ad9dd7446385`
- H11 ANE segment geometry on this build, and the single `cmp w, #0x581`
  site with its handler
- A successful run of the KASLR resolver on this A15 — slide `0x33528000`,
  87 votes to 14, 159s of the 600s budget, no crash. A15 isn't in the tested
  list, so that datapoint may be worth something on its own.
- A device that is staying on 24A437 and can test whatever lands

Happy to hand over anything measurable from userspace. Would a 24A437 variant
be worth adding alongside this?
