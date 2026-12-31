# N8 result, December 31, 2026 (go-flows half)
**Passed.** 28,822 rows judged by the frozen solver: 14,855 rows the recorder can write, all BUILT; 13,967 rows it cannot write, all IMPOSSIBLE. No wrong verdict, none undecided.
Truth came from the recorder: 341,278 packet lists generated and recorded, all lists of five small families. Files: exact_goflows_*.json.

| Family | Packet lists | Rows in the complete set | Asked | Not writable | Wrong |
|---|---|---|---|---|---|
| Joint | 34,952 | 2,473 | 4,500 | 2,013 | 0 |
| Length | 18,724 | 1,161 | 4,161 | 2,053 | 0 |
| Window | 18,724 | 1,161 | 4,161 | 1,938 | 0 |
| Flags | 133,152 | 3,201 | 4,500 + 4,000 | 0 + 3,842 | 0 |
| TTL | 135,726 | 5,722 | 7,500 | 4,121 | 0 |

Typed triggers in the TTL family: Bachl first packet, 0 of 1,000 writable. Hoyheim greatest 66, 281 of 1,000 writable. Hoyheim 66 and 61, 67 of 1,000 writable. The solver was right on each.

## To be said with it
- Small connections only: at most 5 packets (3 for flags). It says nothing on long connections.
- No time columns: 38 of the 48 columns.
- 99,328 of the flag lists were split by the recorder into several rows and left out.
- The flags family as first planned had no unwritable row. The second flags test (4,000 rows, exact_flags2.py) was added after seeing that. It is written as an addition at the end of PLAN_N8.md, which is why PLAN_N8.md no longer matches MD5_N8. The two programs still match.
- This half is go-flows only. nProbe: see below.

## Strength and outside attack (added 11 AM)
A second session reviewed exact.py and attacked longer connections (n8b_attack/RESULT_N8B.md): no wrong IMPOSSIBLE found in 4,308 real rows of 6 to 40 packets (4,299 built, 9 undecided) and 7,000 near-miss rows. 4,321 of the 10,125 unwritable forged rows here (first four families) break a one-line rule, 5,804 do not. Write "no wrong verdict found", never "proven".

# nProbe half, December 31, 11:10 AM: passed
nProbe 11.2 recorded all 341,278 packet lists, one row each, none split or missing. 15,240 different rows judged: no wrong verdict, none undecided. Files exact_nprobe_*.json. Two families were judged on the laptop, three on the PC, same program (same md5).

| Family | Rows in the complete set | Different rows asked | Wrong |
|---|---|---|---|
| Joint | 581 | 3,000 | 0 |
| Length | 910 | 3,000 | 0 |
| Window | 363 | 2,625 | 0 |
| Flags | 3,168 | 6,240 | 0 |
| TTL | 155 | 375 | 0 |

Typed Hoyheim triggers in the TTL family: greatest 66, 130 of 155 writable; 66 with 61, 126 of 155 writable.
**To be said with it.** At most 5 packets. 17 columns, no time. These columns are least, greatest, first, sum and OR, with no mean or standard deviation, so the question is easier than on go-flows. The TTL family has only 155 rows, as nProbe hides the TTL of the first packet. Table counts in the json files count a row twice when it was both written and forged; 15,240 is without repeats. The 28,822 of the go-flows half counts answers, not different rows.
