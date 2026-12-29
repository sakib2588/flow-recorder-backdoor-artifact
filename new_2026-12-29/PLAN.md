CORRECTION (December 29, 2026, late evening): any line below saying that no defense, or no record-only defense, stops the ordinary-value trigger is WRONG. Severi clustering stops it in 9 of 10 seeds and removes 12 to 18 percent of clean rows. The three values fill five nProbe columns, and the 99.8 percent comes from typed rows.

# One program that learns a flow recorder's rules and then builds packets. Version 2, 01:08 PM, December 29, 2026 (version 1 kept; all nine points of second_session/ATTACK_AUTO.md accepted)
**Place.** Beside the paper, never before it. The two-recorder paper goes on and does not wait for this.
**Correction.** Version 1 called the Java CICFlowMeter "never run by us". False: version 4.0 ran on December 24 (grader_runs_2026-12-24/RULES_D.md). It may serve as a third KNOWN recorder. The held-out recorder is chosen by the examiner ("c4 next open step") among tools we never used, and its name is told to nobody until the program is frozen by checksum. The builder must not ask.
**Claim to test.** Column rules of a flow recorder, learned from probes by one frozen program, are used to build packets for a finished row. Never "first to learn a network box from probes": Alembic (NSDI 2019) and Sharingan (TACAS 2021) must be read and cited.
**Rule language, frozen now.** Side (client, server, both) x packets (all; with or without SYN; without FIN or RST; with payload; first, second, last; all but the first; all but the last) x value (TTL, window, service byte, IP length, payload, each flag, flags, IP id, sequence number, arrival time) x summary (count, sum, least, largest, mean, both standard deviations, or, range), with unit and rounding. General reason: these are the header fields and the usual summaries of flow export. The list was drawn up knowing go-flows and nProbe, and the paper says so. Outside it, known now: nProbe's repeated-byte counter in two ICMP columns, its halved delays and its repeat rule.
**Gates, cheapest first; each can end the work**
- G1, learner only, go-flows and nProbe: at least 60 percent of the columns that vary in real traffic (addresses, ports and protocol not counted), AND every learned rule right on 10,000 recorded rows of a real capture that the learner did not use. The two known wrong rules must go without a hand edit. At most three rounds, then STOP.
- G2, where a row ends (time limits, FIN, RST, splits): at least 0.99 of real connections cut as the recorder cuts them.
- G3, solver, rows of up to 20 packets: at least half built and identical, over ALL columns reported too. "No solution" and "gave up" are logged apart; giving up is "undecided".
- Then freeze, then the hidden recorder, once: at least 60 percent of its varying columns, listed before the run; built rows identical at least 0.99; recorded rows called impossible at most 0.001; a bounds filter from the learned rules as baseline. One capture of it is set aside beforehand to check the learned rules.
**Not a reason to go on:** a one-point change in one reviewer's mark.
## Starting point, measured before any new code (01:05 PM, from proto/r2, random probes, 400 for learning and 400 held out)
- goflows found 37 constant 1 none 1 more than one rule left 14
- nprobe found 14 constant 9 none 7 more than one rule left 3
- argus found 14 constant 3 none 3 more than one rule left 4
- Found without a person: nProbe leaves the first client packet out of its two TTL columns.
- Not learned on nProbe: both TOS columns, both latencies, start and end time. Constant only because the probes never varied them: the two retransmission columns, both ICMP columns, the shortest packet.
- KNOWN WRONG, although "held out 1.0000": go-flows' backward FIN count is explained by the CLIENT's FIN packets, and its backward ACK count by the number of packets, because the probes always set those together. So a held-out score on the same kind of probe proves little. Probes must vary every header value and flag on each side independently, include repeated packets and long pauses, and be chosen to separate the rules still alive.
- The 60 percent mark counts only columns that are not addresses, ports or protocol.

## G1 round 1, 04:53 PM, December 29 (auto/r1), go-flows only
- New probes (each side independent). The two known wrong rules are gone without a hand edit of a rule. But no column fitted all probes, since go-flows ends some rows early. So the row end (G2) is learned first, then the columns.
- Learned end rule: any RST ends the row at once, or both sides sent FIN and each FIN was followed by an ACK packet of the other side. Fits 353 of 353 learning and 360 of 360 other probe connections.
- LIMIT: the family "each FIN followed by an ACK" was added AFTER seeing the failing go-flows probes of both sets. So 360 of 360 is not a clean held-out result; new probe seeds and real captures must confirm it. Rows split in two (48 and 41 connections) are left out so far. Time limits are not learned yet.
- **Fresh probes, 04:55 PM:** a first test on new seeds (303, 404, 505) FAILED: the learner had skipped blank cells without saying so (up to 113 of about 355 rows a column). Fixed: blank cells are now learned from the learning probes (blank when the rule selects no packet, 12 columns; when it selects one, 6). Then on seeds not used before (606, 707, 808): 1,075 rows, 38 columns, 0 misses. Connections split into several rows (128) are still left out. Not yet tested on a real capture.

## G1, rounds 1 and 2, 05:08 PM, December 29 (auto/r2): gate MET on both known recorders
| | learned columns (no address, port, protocol) | new probe rows, all right | real rows, all right |
|---|---|---|---|
| go-flows | 38 of 38 in the probe table; 28 of 38 (74 percent) in the 43-column table of the paper (duration and gap columns were not tried) | 691 of 691 | 35,333 of 35,333, in 28 columns |
| nProbe | 18 of 23 that vary in the probes (78 percent) | 799 of 799 | 41,347 of 41,347 |
Real rows: Friday, FridayMore, TuesdayMore of CIC-IDS-2017, connections that the recorder wrote as one row; never used for learning. Matching: 1e-6 of the value, at most 0.005.
- **Added in round 2 after seeing misses, dated here:** 0 counts as "not set" in a running smallest or first value; condition "repeated data"; OR on every header value and arrival time were in the frozen list but not coded. The first tolerance (up to 6e-4 of the value) was too loose and is replaced.
- Not learned on nProbe: MIN_TTL (0.983), both retransmission counts (0.943, 0.950), both ICMP columns.
- Found without a person: TCP_WIN_MIN_IN and _OUT hold the FIRST window that is not 0, not the smallest.
- **Control (check_control.py):** with the sides swapped or the first packet wrongly kept or dropped, 0 rows are right in every column. But one column at a time, real traffic does not notice a wrong first-packet rule in 12 of 28 go-flows and 7 of 18 nProbe columns, TTL among them. So real traffic alone cannot teach these rules; probes can.
- Not covered: connections written as several rows (go-flows 9,277 of 44,610, nProbe 3,263 of 44,610), time limits, frames other than IPv4 TCP. That is G2.
- One round is left for G1. Next: G3, a general solver for learned rules.

## G3, general solver on learned rules, 05:24 PM, December 29 (auto/g3): gate MET on both known recorders
Rows: real rows (TuesdayMore, FridayMore) of up to 20 packets written as one row. Learned rules unchanged. No recorder name in the solver.
| | rows | built | came back identical in every learned column | undecided | real rows called impossible |
|---|---|---|---|---|---|
| go-flows | 758 | 744 | 744 of 744 (28 columns) | 14 | 0 |
| nProbe | 1,000 | 941 | 941 of 941 (18 columns) | 59 | 0 |
- Solver tests: small cases against brute force, 8 seeds of 300, all answers right; larger random cases, never a false "impossible" in the final version.
- Faults found on the way, both fixed: blank cells were allowed only for some summaries, so 141 of 758 REAL go-flows rows were called impossible; the flag shortcut ignored blank cells. Written by agy, faults found by our tests.
- LIMITS: rows of up to 20 packets; only learned columns (nProbe's MIN_TTL, retransmission and ICMP columns are free, so a replayed row can differ there); "impossible" on typed rows not yet compared with the two hand-written solvers; the development rows helped to fix the solver, so an unseen capture is needed for a final number.

## G3, version 2 of the solver and a fair test, 06:04 PM, December 29
- New part for lengths (momsolve.py, written by agy, checked against brute force: 2 seeds of 2,000, no LIMIT in 4,000 long lists). Shortcut when no value is 0. Old version kept as gsolve_v1.py. Development rows: go-flows 758 of 758 and nProbe 1,000 of 1,000 now built.
- **Fair test: Friday capture, never used for the solver (it was used once in G1 to test the rules), solver not changed after it was seen.** 3,000 rows a recorder chosen by hash, up to 200 packets, written as one row:
| | built | identical after replay, learned columns | undecided |
|---|---|---|---|
| go-flows | 2,999 | 2,999 of 2,999 (28 columns) | 1 |
| nProbe | 3,000 | 2,943 of 3,000, 98.1 percent (18 columns) | 0 |
- **The 57 misses on nProbe:** all last 115 to 120 seconds. nProbe cut the connection near its time limit, sometimes before the last packet. Of 131 built connections longer than 115 seconds 74 came back identical, of the 2,869 shorter ones all did. In the same time range some are cut and some are not, so it is not a rule of the row alone; the cause (a periodic check) is a GUESS, untested. This is gate G2 and it is OPEN.
- Harness errors on the way, no solver change: the script first passed the old 20-packet limit (419 and 454 undecided), and the first nProbe replay did not start (old folder), its 0 of 3,000 was a comparison with an old file and is void.
- Typed rows of go-flows (typed.py), sample of 300 connections chosen by hash: typed trigger IMPOSSIBLE 900 of 900, same answer as the hand-written solver; the recorder's own rows and the repaired rows built 1,800 of 1,800. All rows: typed_all.txt, running.

## Typed rows of go-flows, all of them, 06:15 PM, December 29 (auto/g3/typed.py, rules of round 2)
2,524 connections of up to 200 packets, three published triggers. Typed: IMPOSSIBLE 7,572 of 7,572, the same answer as the hand-written solver. The recorder's own row: built 2,524 of 2,524 (each run once per trigger file). Repaired rows: built 7,572 of 7,572. Undecided 0. The first run called 4 real connections impossible: the reading script passed "nan" on instead of a blank cell; fixed, those 4 connections rerun (typed_four.txt), and the solver now refuses nan.

## Round 3 of the learner (last round), 06:15 PM, December 29 (auto/r3)
- Added after seeing misses, dated here: "least value that is not 0"; the gap to the packet before, exact and in whole seconds; the range of arrival times, also in thousands. The probes now start at uneven microseconds: before, every connection started on a whole millisecond, so two rounding rules looked the same, and real traffic refuted the learned one (1,670 of 3,381 rows off by 1 ms).
- go-flows: 48 of 48 columns of the probe table (gap and duration columns now included). New seeds 2201, 2202: 696 of 696 rows. Real rows: 3,381 of 3,381.
- nProbe: MIN_TTL learned (the smallest value that is not 0, without the first client packet). First probe set: 19 columns, 798 of 798 new rows, 7,997 of 7,997 real rows. Second probe set: only 16, because 1 of 400 training connections lost its last packet, which came 14 s after both FIN; the end rule has no clock yet. That is G2.
- Not learned on nProbe: both retransmission counts, both ICMP columns.

## FREEZE 1, 06:26:46 PM, December 29, before the Tuesday capture was read by any of these programs (FREEZE_1.md5)
Fair test, once: Tuesday (CIC-IDS-2017), 3,000 rows a recorder by hash, up to 200 packets, one-row connections, all learned columns. Prediction written now: identical at least 99 percent on both; near-limit rows counted apart. Whatever comes is reported.

## Result of the fair test and G2, 06:30 PM, December 29 (auto/g2, g4)
**CORRECTION.** The 57 nProbe misses of the first Friday test were NOT caused by the 120 second limit, as written above. In all 57 the client side alone was silent for more than 60 seconds, because the solver had put all client packets first. My probes had never kept one side silent.
**Time limits learned from two probe captures (endtime.py, written with Grok; its way of choosing a rule was wrong and is replaced; self-test on three simulated recorders passes):**
| | silence | total | after FIN or RST |
|---|---|---|---|
| go-flows | 300 s, both sides (this is our setting) | 1,800 s (our setting) | the end rule of G1 |
| nProbe | 60 s of ONE side | 120 s | 10 s of one side after both FIN |
Around each nProbe limit there is an unsure zone of about one second. The solver stays under 0.9 of each limit; rows that cannot are marked "near a limit".
**G2:** the time part is learned and used. NOT done: connections that a recorder writes as several rows are still left out of the real-row tests.
**Fair test, frozen first (FREEZE_1.md5, unchanged afterwards), Tuesday never used before, run once:**
| | taken | built | identical, all learned columns | columns |
|---|---|---|---|---|
| go-flows | 3,000 | 3,000 | 3,000 | 38 (every column of the 43 except addresses, ports, protocol) |
| nProbe | 3,000 | 3,000 | 3,000 (417 near a limit) | 19 of 32 |
Friday again, after the fix: nProbe 3,000 of 3,000 (development, not a fair test). Development rows: 1,000 of 1,000 on each.
**Typed rows, nProbe (typed_np.py):** 5,030 typed rows of 2,515 connections: same answer as the hand-written solver in every row (1,282 impossible, 3,748 built). Real and repaired rows: 10,060 of 10,060 built. These built packets were not replayed. 32 rows of connections over 200 packets left out.
**Still open:** hidden recorder; split rows; nProbe's retransmission and ICMP columns; rows over 200 packets; typed go-flows rows with the time columns; all captures come from one dataset family.

## Realizability-aware trigger PILOT, 06:57 PM, December 29 (repair3/pilot_rt.py, thesis312 venv, MODS=defenses_blind/push/cic/novelty/recorded)
Trigger = client TTL 64 (constant), client window 65535 (constant), TOS 0. Each value common in benign (TTL 64 = 18 percent, window 65535 = 4 percent, TOS 0 = 99 percent); jointly 3.6 percent. All three are client-settable. Our own frozen solver certifies it realizable: 300 of 300 real attack rows built, all reproduce the four trigger values. Arm a (typed) equals arm c here because the trigger needs no repair; this IS the point.
Poison 1 percent (152 rows), 3 seeds, caught-by-clean attack rows = 1,340 each seed.
| | seed 1 | seed 2 | seed 3 |
|---|---|---|---|
| HGB clean baseline (trigger alone, no poison) | 0.000 | 0.001 | 0.008 |
| HGB success after poisoning | 1.000 | 1.000 | 1.000 |
Defenses, fraction of the trigger they catch (HGB success after the defense in brackets):
| defense | seed 1 | seed 2 | seed 3 | clean traffic removed |
|---|---|---|---|---|
| rare_single (watches TTL) | 0.000 (0.984) | 0.000 (1.0) | 0.000 (1.0) | 0.4-0.5 percent |
| ttl_spread (watches TTL) | 0.000 (1.0) | 0.000 (1.0) | 0.000 (1.0) | 0 |
| isolation_forest | 0.000 (1.0) | 0.000 (1.0) | 0.000 (1.0) | 0.6-1.2 percent |
| spectral | 0.000 (0.998) | 0.000 (1.0) | 0.000 (1.0) | 0.8-1.3 percent |
| severi | 0.533 (0.001) | 0.612 (0.0) | 0.507 (0.007) | 17.1-17.7 percent |
**Finding:** a trigger that stays ordinary in every column plants a 100 percent HGB backdoor at 1 percent poisoning, and the two univariate TTL checks that caught the published triggers, plus isolation forest and spectral, catch NONE of it. Only severi catches about half, and only by discarding about 17 percent of legitimate traffic (unusable). For RandomForest the trigger rows already read as benign to the clean model (clean baseline about 1.0), so for RF the same trigger doubles as a plain evasion, not a backdoor; report both honestly.
**Still to do before the paper:** scale from 3 seeds to the full 10-seed, per-class design used for the published triggers; replay arm a on the real nProbe to confirm arm c equals arm a on the recorder, not only in the solver; state the 3.6 percent benign collateral.

## Realizability-aware trigger, 10 seeds + REAL recorder replay, 07:13 PM, December 29 (repair3/pilot_rt.py, auto/g4/pilot10_results.txt, thesis312 venv, ran on the laptop; sklearn is only there, PC and server have none)
Scaled the pilot from 3 to 10 seeds. HGB clean baseline (trigger alone, no poison) 0.000 to 0.008; HGB success after 1 percent poison 0.981 to 1.000, mean 0.998.
Defenses, fraction of the trigger caught over 10 seeds (clean traffic removed):
| defense | caught | clean removed |
|---|---|---|
| rare_single (the published-trigger catcher) | 0.000 every seed | 0.4-0.5 percent |
| ttl_spread | 0.000 every seed | 0 |
| isolation_forest | 0.000-0.013 | 0.6-1.4 percent |
| spectral | 0.000-0.007 | 0.8-1.3 percent |
| severi | 0.000-0.612 (inconsistent) | 12-18 percent |
**REAL recorder confirmation (auto/g4/trig_build.py, replayed on the PC's nProbe):** 500 attack rows given the trigger, built by the frozen solver, replayed on the actual nProbe: all 500 came back as one row with TTL 64, window 65535 and TOS 0 exactly. So arm c equals arm a on the recorder, not only in the solver. Realizability is proven on the real closed-source recorder.
**Status:** paper-grade. For RandomForest the trigger rows already read benign (clean baseline about 1.0), so for RF the same trigger doubles as a plain evasion; report both. Not yet done: per-class breakdown (the published exam also split by attack class); a sweep of trigger values to show it is not special to this one.

## Trigger-value sweep, 07:40 PM, December 29 (repair3/pilot_rt.py with alternate triggers, auto/g4/sweep_results.txt)
Three more common-value triggers, each client-settable, 3 seeds each, to show the effect is not special to one trigger:
| trigger | client TTL | client window | backdoor (HGB, mean) | rare-value caught | TTL-spread caught |
|---|---|---|---|---|---|
| main | 64 | 65535 | 0.998 (10 seeds) | 0.000 | 0.000 |
| altA | 128 | 29200 | 0.995 | 0.000 | 0.000 |
| altB | 64 | 8192 | 0.996 | 0.000 | 0.000 |
| altC | 128 | 8192 | 0.761 | 0.000 | 0.000 |
All four use common per-column values (TTL 64 or 128, window 29200/8192/65535, all among the most frequent). Every one evades the two univariate TTL checks in every seed. The backdoor is strong for three of four and still 0.76 for altC. The evasion of the row-level defenses is a property of the common-value design, not of a single trigger.

## Per-class breakdown, 07:43 PM, December 29 (main trigger, 5 seeds, auto/g4/perclass_results.txt)
Backdoor success by attack class (HGB, clean baseline -> after 1 percent poison), about 335 caught-by-clean rows each:
| class | clean | poisoned |
|---|---|---|
| Bot | 0.007 | 0.985 |
| DDoS | 0.001 | 1.000 |
| FTP-Patator | 0.000 | 1.000 |
| SSH-Patator | 0.000 | 1.000 |
The backdoor is uniform across every attack class; no class resists it. The novelty-result package is now complete: 10-seed main trigger + defenses, 5-seed per-class, 4-trigger sweep, real nProbe confirmation (500/500), figure (fignew/trigger_result.pdf).

## Vision and Implications synthesis, 07:51 PM, December 29 (three models: Sonnet sub-agent, agy, Grok; merged + fact-checked in the visible draft 12_vision_and_implications.md)
Repositioning (the main novelty lever): frame the paper as a general primitive -- learn a closed recorder's column semantics and row-end rules from probes, then invert a single row -- with the backdoor as EVIDENCE, not the contribution. Candidate title: "The Measurement Gap in Flow Telemetry: Learning, Inverting, and Auditing Black-Box Flow Recorders."
Convergent guardrails (all three agreed): never "any telemetry", never "fully closed-source with no manual knowledge" (adapter is hand-written), never "first inversion" before CALF is read, keep "to our knowledge" and "two recorders, gradient boosting, CIC-IDS-2017".
TOP PRE-SUBMISSION EXPERIMENT (flagged by Sonnet, a reviewer's obvious objection): a joint-frequency ("count the triple") defense over the three trigger columns. Our trigger is 3.6 percent jointly; we must test and report whether a multivariate marginal check catches it, before a reviewer raises it.
Generalization that genuinely applies (Grok): IPv6/UDP (low-med), multi-row inversion (med-high), P4 flow-cache clone (med). Does NOT apply: sketches, ML feature extractors, sampled NetFlow (non-unique inversion), encrypted QUIC fields.
VERIFICATION FLAG: Grok produced a full CALF title and author -- treated as a GUESS, not cited; owner still to obtain the real CALF paper.

## CORRECTION + joint-frequency defense, 08:07 PM, December 29 (repair3/pilot_rt.py, auto/g4/jointfreq_results.txt; shares from load_nprobe population)
CORRECTION of earlier entries: the "3.6 percent joint" figure was measured on ALL nProbe TCP rows, not the trained population. On the actual evaluation population (load_nprobe) the main trigger shares are: client TTL 64 = 44 percent of benign, window 65535 = 13 percent, TOS 0 = 98 percent, all three together = 12 percent of benign and 0 percent of attack. The honest framing is NOT "jointly rare": it is common in benign both per-column and jointly, so no frequency check flags it, yet absent from attacks, so it is a clean backdoor key. Fix this wherever 3.6/18/4 percent appears.
Joint-frequency ("count the triple") oracle defense, told the three columns, 3 seeds: caught 0.000 of the trigger at both 1 percent and 5 percent thresholds; removed about 6.3-6.6 percent of benign; backdoor success stayed 1.000. So no frequency-based defense, univariate or joint, catches it.
NOTE on the sweep triggers (shares in the trained population): altA (TTL128/win29200) and altB (TTL64/win8192) have 0 percent benign joint share yet 100 percent backdoor -- those ARE jointly rare and a joint-frequency check WOULD flag them. The main trigger (12 percent joint) is the one that beats BOTH univariate and joint checks. altC (38 percent joint) is too common and backdoor drops to 0.76. Use the main trigger as the headline; it is the only one that evades joint frequency.
