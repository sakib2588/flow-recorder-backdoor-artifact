# N15: an informed hand checker for nProbe (names plus public facts)
Written 4:20 PM, December 31, 2026.

**Not blind.** I have read the learned rules, and ablate.py (N8d) already scored reading B below. So the readings are fixed here, all are reported, and none is picked as "the" result after scoring.

## Public facts found (guide read today; ntop/nProbe issues searched for each of the 17 columns; two web searches)
1. Official guide, flow information elements: each column is described as its name says (Min flow TTL; Min TCP Window src to dst; Cumulative of all flow TCP flags; Longest packet of the flow). No exception is stated. Saved: sources/guide_elements.html.
2. Issue 690 (opened October 30, 2026, nProbe 10.7.240820 on Windows, not our build), follow-up in the same text: "changing the TTL of reverse-direction packets or the first forward TCP packet did not always affect the exported minimum/maximum TTL. However, changing the second forward TCP packet was reflected". It also reports zeros. Saved: sources/issue_690.json.
3. Nothing public found on the smallest window taking the first value that is not 0. Absence in my search is not proof.

## Readings (everything else read by name)
- A: names only.
- B: TTL from client packets after the first; 0 if there are none. (The sharpest reading of fact 2.)
- C: TTL from all packets but the first client packet; 0 if none. (Takes only the first-packet part.)
- D: TTL from all client packets. (Takes only the reverse-direction part.)
- E: a row passes if any of A to D can write it. (A careful analyst, since the report says "did not always".)
