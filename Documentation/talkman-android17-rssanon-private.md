# Android 17 anonymous RSS reporting — owner-private patch

The selected Android 17 R1 memory-statistics consumers expect the `RssAnon` status field, absent from the legacy kernel's current status output. Per the owner's request this PR is documentation only; the reviewed narrow change remains in the owner's private repository:

[Private patch (owner access required)](https://github.com/KrzysMak1/talkman-private/blob/431824a8b3016c0dac1a93b3738e5a80f7d8ec07/lineage24-system-patches/Talkman24-kernel-RssAnon-system.patch)

It targets the public hardware test aggregate `19b358780d40318dea7ed0511b7ab991c6571622` (tree `0021507af9a3290085237c300e38ead4cfa86e0e`). The owner-private README records its exact digest and expected resulting tree. Neutral source tests are 72/72 on the candidate and hardware aggregate with the private patch applied; standalone standard kernel compilation and 17 modules passed. This notes a real read-only statistic, not a change to process-management policy or proof of working ROM/phone runtime. No implementation is included here.
