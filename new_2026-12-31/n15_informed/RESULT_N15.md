# N15 result: informed hand checker for nProbe, on the 6,210 N8d rows
Reading A reproduces N8d (387 and 2,523). B matches ablate.py mode T. Frozen solver with learned rules: 0 errors (N8d).

| Reading of the public TTL report | Accepts, nProbe cannot write | Rejects, nProbe can write | All |
|---|---|---|---|
| A: names only | 387 | 2,523 | 2,910 |
| B: client packets after the first | 237 | 0 | 237 |
| C: all packets but the first client one | 363 | 2,478 | 2,841 |
| D: all client packets | 387 | 2,523 | 2,910 |
| E: any of A to D may write the row | 423 | 0 | 423 |

**What it says.**
- One sentence of one public report, read the right way, removes 2,673 of the 2,910 errors. All 2,523 false rejections go.
- Under B and E every error left is a row accepted that nProbe cannot write. Under B all 237 are in the window family (the smallest window is the first value that is not 0; I found nothing public on it).
- The result hangs on the reading: the report says "did not always affect". C and D are barely better than names.

**Limits.** Not blind (see FACTS_N15.md). One search of the guide, the issue tracker and the web. The report is about version 10.7 on Windows. Rows have at most 5 packets.

