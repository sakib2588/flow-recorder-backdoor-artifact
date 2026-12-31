# N8d result, December 31, 2026: nProbe rows that pass the easy checks
**Passed.** The frozen solver judged 9,058 rows: no wrong verdict, none undecided. Files n8d_FAMILY.json, plan and program unchanged since the freeze (MD5_N8D, 11:19 AM).

## Planned part: three judges on the 6,210 rows that pass all easy checks
| Family | Rows | Not writable | By-name checker accepts, but nProbe cannot write | By-name checker rejects, but nProbe can write | Solver errors |
|---|---|---|---|---|---|
| TTL | 215 | 60 | 60 | 5 | 0 |
| Length | 1,334 | 424 | 0 | 230 | 0 |
| Window | 600 | 237 | 201 | 104 | 0 |
| Flags | 3,168 | 0 | 0 | 2,080 | 0 |
| Joint | 893 | 312 | 126 | 104 | 0 |
| Sum | 6,210 | 1,033 | 387 | 2,523 | 0 |

- The easy checks accept all 6,210 by design, so they are wrong on all 1,033.
- The by-name checker knows every packet list and all arithmetic, but trusts the column names. It is wrong on 2,910 rows.
- Only 709 of the 6,210 rows are new since N8, 22 of them not writable. This is a closer look at N8, not a new sample.
- **My forecast was wrong.** I expected errors only in the TTL and joint families.

## Why the names mislead (exploratory, after the result: ablate.py, friendly.py, base2.py)
Two learned rules explain all 2,910 errors. With both switched on, the by-name rows equal nProbe's set exactly in all five families.
1. **MIN_TTL and MAX_TTL** read only client packets after the first. With one client packet, nProbe writes 0. This rule alone clears four families.
2. **TCP_WIN_MIN_IN and TCP_WIN_MIN_OUT** hold the first window that is not 0, and not the least. Client windows 3 then 1 give 3. In the window family the value is not the least in 12,806 of 18,724 lists.

Fairness checks: a checker that reads TTL from client packets only makes the same number of errors. Three sets of quirks that I guessed by hand did not help overall (3,189, 3,000 and 3,000 errors).
All errors in the length and flags families, 2,310, come from the TTL rule. Say so: the large sum of wrong rejections is mostly one quirk, not thousands of separate finds.

## On real traffic (exploratory: names_real.py, names_real_all.json)
**DO NOT USE the 30.1 percent as a headline. See the second correction at the end.**

All 16,568 usable one-row connections of 2 to 200 packets in the six CTU-Normal captures, nProbe rows against the original packets:
| Column | Not what the name says | Learned rule holds |
|---|---|---|
| TCP_WIN_MIN_IN | not the least window in 4,995 of 16,568 (30.1%); in 2,527 not even the least non-zero one | 16,568 of 16,568 |
| TCP_WIN_MIN_OUT | 3,845 of 16,473 (23.3%); 2,385 | 16,473 of 16,473 |
| MIN_TTL, MAX_TTL | not the range of the client packets in 75 of 16,568 (0.5%) | 16,568 of 16,568 |
| TCP_WIN_MAX_IN, OUT | never wrong | not counted |

The TTL pair also leaves out all server packets, so it is not the range of the whole connection in 16,453 rows. A reader may expect that, so do not use it as the headline.

## Limits
One nProbe build and one template. The N8d rows have at most 5 packets. The real traffic is normal traffic from single hosts. The easy checks were chosen after N8.

## The official guide (read December 31, 2026)
https://www.ntop.org/guides/nprobe/flow_information_elements.html describes the fields as "Min TCP Window" (src->dst and dst->src), "Min flow TTL" and "Max flow TTL". It mentions neither the first window that is not 0 nor the skipped first packet on the lines of these fields. So the recorded value differs from the guide, and not only from the name.
The guide online may describe a newer release than our build 11.2.261008. Print the date read and our build. I read only the lines of these fields.

## Correction (December 31, 2026)
The window rule is not a new find of this test. The paper's supplement (tab_reads, tab_known) already said that nProbe's smallest window takes the first packet, and that this still needed a test of its own. New here: the count on real traffic, "first that is not 0" checked on every connection, and the comparison with the guide.

## CORRECTION by a second count, December 31, 2026 (recount_win2.py, agrees with a third count)
The 30.1 percent is about raw header fields. It comes mostly from RST packets (window 0) and window scaling. TCP_WIN_MIN_IN not the least client window: raw 4,995 of 16,568; raw without RST 2,547; in bytes 3,474; in bytes without RST 155 (0.9 percent). OUT, same order: 3,845, 2,385, 1,741, 104 of 16,473. The field equals the SYN window in 16,564 of 16,564. Do not use 30.1 percent as a headline. Removed from the abstract.

## Second correction (December 31, 2026): the 30.1 percent is mostly an artifact
Found in an independent check, confirmed here with win_bytes.py. I compared raw window fields. That mixes two things in: reset packets, whose window field is usually 0, and window scaling, where fields after the SYN are in larger units.
| Least window taken over | Client, of 16,568 | Server, of 16,473 |
|---|---|---|
| raw fields, all packets (my old figure) | 4,995 (30.1%) | 3,845 (23.3%) |
| raw fields, no resets | 2,547 (15.4%) | 2,385 (14.5%) |
| window in bytes, all packets | 3,474 (21.0%) | 1,741 (10.6%) |
| window in bytes, no resets | 155 (0.9%) | 104 (0.6%) |

- Stands: the column holds the first window that is not 0, in every connection. In the small families, client windows 3 then 1 still give 3. The N8d table does not change.
- Falls: that the name misleads "in 30 percent of real connections". Under the reading an engineer would use, the column is right in 99.1 percent.
- The greatest-window column is the greatest raw field in every connection, and differs from the greatest window in bytes in 2,392 client sides (14.4 percent). So the least column is close to bytes and the greatest is in raw units. I found this after the fact; it needs its own check before any use.
- There is no longer a reason to contact ntop about the window column.
