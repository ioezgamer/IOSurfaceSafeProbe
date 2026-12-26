# Version corta, para los PR #22 (iPhone14,2) y #23 (iPhone14,7)

Same A15 family, one build below you — **iPhone14,3 / 24A437 (27.0)**.

I ran Terminus's KASLR resolver on this A15: slide `0x33528000`, 87 votes to 14,
159s of the 600s budget, no crash. A15 isn't in the project's tested list, so
that may be worth a datapoint for your row too.

I also have the exact 24A437 kernelcache (sha256
`742714192f267bf7fbfe3de8c5437b534d7f305bf87c8b77c4d1ad9dd7446385`), the H11 ANE
segment geometry on this build, and a device staying on 24A437 to test with.

Worth noting none of the 19 open PRs target 24A437 — everyone converged on
24A446. If a 24A437 row is of interest to anyone working the A15 family, I can
supply measurements and run tests on hardware.
