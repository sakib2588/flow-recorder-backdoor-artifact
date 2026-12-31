# N2 result: the frozen learner and solver on ipfixprobe

December 29, 2026. Plan and marks: PLAN_N2.md, fixed before the first probe (MD5_before_first_probe). The 21 frozen files are unchanged.

| Mark | Required | Got | Verdict |
|---|---|---|---|
| 1. Varying primary columns learned | at least 70 percent | 12 of 19 (63 percent) | MISSED |
| 2. Tuesday rows rebuilt and identical after replay | at least 2,970 of 3,000 | 3,000 of 3,000 | met |

Learned (right on every held-out probe connection): packets, bytes and TCP flags per side, start, end, TTL and window per side.
Not learned: sflg, stcpo, dtcpo, stcpm, dtcpm (constant in the probes, which never set other IP flags, TCP options or MSS) and dflg, tcpsynsize (no rule fits). The miss was predicted in the plan: the rule language has no IP flags, options or MSS. None of the 32 histogram columns was learned (no mark).
Row ends and time limits were learned without help: 30 s of silence and 300 s in total (safe values 26.46 s and 269.64 s).

## Limits
ipfixprobe's standard record has no means or standard deviations, so mark 2 is an easier test here than on go-flows or nProbe.
"Identical" covers the 12 learned columns only; a replayed row can differ in the other seven and in the histograms.
12,276 of 13,589 Tuesday connections were eligible; 1,101 written as several rows were left out.
The builder chose the recorder. Tuesday had been used for the other two recorders, with no solver change after it.
