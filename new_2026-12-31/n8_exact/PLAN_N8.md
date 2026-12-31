# N8: are the verdicts right? An exact test against the recorder
Written December 31, 2026, before any recording or verdict of this test.

## Idea
In a small family of connections every packet list can be generated and recorded. The rows that come out are ALL rows the recorder can write there. A verdict on a row is then right or wrong, with no appeal to the learned rules.

## Families (go-flows). First packet from the client, every order of sides, every value, every length up to n
- TTL: six values 61 to 66, n up to 5. - Length: 40 to 43 bytes, n up to 5. - Window: 0 to 3, n up to 5.
- Flags: all 32 subsets of FIN, SYN, RST, PSH, ACK, n up to 3 (connections that the recorder splits are dropped from the set of rows).
- Joint: TTL 63 or 64, length 40 or 41, window 1 or 2, n up to 4.
Other header fields stay fixed. Packets are 1 ms apart. The 38 learned columns without time are asked for and compared.
Why the set is complete beyond the family: the row holds packet counts, and per direction the least and greatest TTL, length and window and the ACK, SYN, FIN, PSH and CWR counts, so any other packet list with that row needs the same values. Flag bits that go-flows does not export here (URG, ECE) are not varied.

## Rows asked, for each family
1. Written: up to 1,500 different rows of the complete set, by hash.
2. Forged: 3,000 rows. A written row in which one, two or three cells are replaced by the cells of another written row with the same two packet counts. So every single cell is plausible.
3. Typed triggers, TTL family: Bachl et al. (first client TTL one step up, their population standard deviation), Hoyheim et al. (greatest client TTL 66; greatest 66 and least 61), typed into written rows, up to 1,000 each.
Truth: the row is in the complete set or not.

## Solver
Frozen (auto/FREEZE_1.md5), default value ranges, not told about the family.

## Marks
No wrong BUILT and no wrong IMPOSSIBLE in any family. UNDECIDED at most 5 percent. Any wrong verdict is reported with its row.
Forecast (guess): both met 0.6; the flags family is the likeliest to fail.

## nProbe
The same captures go through nProbe when the PC is back, 19 learned columns, same marks.

## Addition, December 31, after the flags family was read
All 3,000 forged rows of the flags family were writable, so it tested no impossible verdict. Added test, exact_flags2.py: 4,000 rows drawn from the whole cube of flag counts, each count 0 to one more than the packets of its side, for every packet count pair of the family. Same truth, solver and marks.

## nProbe half, written 11:10 AM, December 31, before any of these captures met nProbe
Same five captures, nProbe 11.2 on the PC, program exact_np.py. The 17 learned columns without the two time columns (the plan above said 19; start time is different for every connection, so it cannot be part of a set of rows). Written and forged rows as above; a cell is forged only where the family varies it. Typed triggers in the TTL family: Hoyheim greatest 66, and 66 with 61 (the step of Bachl et al. has no standard deviation column here). Flags: written, forged, and a cube of 3,000 rows (client, server and joint flag cell each drawn from all 32 subsets).
Connections that nProbe writes as several rows, or not at all, are counted and left out of the set; a row found only there is looked up before a verdict is called wrong. Same marks: no wrong verdict, UNDECIDED at most 5 percent.
