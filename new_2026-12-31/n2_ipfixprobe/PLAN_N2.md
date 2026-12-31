# N2: the frozen learner and solver on a recorder they never saw (ipfixprobe)

Written December 29, 2026, before any probe or real capture was learned from with ipfixprobe. Marks do not change after the first probe is recorded.

## Recorder
ipfixprobe (CESNET), commit 7dcb5e2, built from unchanged source (one missing system header given as a compiler flag). Plugins: basicplus and phists, text output, default cache settings. Not used before in this project. The builder chose it, not a separate examiner as auto/PLAN.md wanted.

## Program
The 21 files of auto/FREEZE_1.md5, unchanged, and the same probe captures as for go-flows and nProbe (r3/train, r3/test, g2/cap_a, g2/cap_b). New code: the adapter that runs ipfixprobe and names its printed values, and a runner that hands it to the frozen programs. The only value supplied by hand besides that is the pair of packet-count column names that r3/cut.py needs, as for the other two recorders.

## Columns
Primary set: the 19 values of the standard record and basicplus, addresses, ports, protocol and MACs not counted (packets, bytes and TCP flags per side, start, end, TTL, IP flags, window, TCP options, MSS per side, SYN size). As the project has defined it since auto/PLAN.md, a mark is taken over the columns that vary in real traffic; the list is fixed from the Tuesday capture before learning, and the share over all 19 is reported beside it. Secondary set, no mark: the 32 histogram counts of phists. The nettisa, pstats and bstats plugins print nothing or lists and are not tested.
"Learned" means a rule that is right on every held-out probe connection (held out 1.0000), as the frozen solver loads it.

## Pass marks
1. At least 70 percent of the varying primary columns learned.
2. 3,000 Tuesday connections (up to 200 packets, written as one row, chosen by hash): at least 2,970 rebuilt as packets whose replayed row matches in every learned column, by the frozen rule r3/infer.same.
A miss is reported as a miss. No rule, probe or solver change during the run.

## Expected before the run
The rule language has no IP flags, TCP options or MSS. If all 19 columns vary, at most 13 can be learned (68 percent) and mark 1 will be missed for that reason. The histograms are outside the language too.

## Limits
The Tuesday capture was used in the earlier tests of the other two recorders (the solver was not changed after it). Packets are not sent over a network and no model is trained.
