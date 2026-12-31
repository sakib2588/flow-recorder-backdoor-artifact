# N7, nProbe half, December 31, 2026: PASSED (mark 99 percent)
nProbe 11.2 on the PC. 3,000 rows from the six captures, 2,991 written again in all 27 compared columns (99.7 percent): 19 learned, 6 by hand rules, and MIN_IP_PKT_LEN and MAX_IP_PKT_LEN, which are 0 in every row and prove nothing. The paper says 25. Recount without the scorer: 2,991 (why_unbuilt.py, ctu_np_unbuilt.json).
- 8 rows not replayed. The solver built packets for all 8 on the 19 learned columns. The later step that adds retransmissions and handshake delays, for the 8 other columns, found no arrangement. No row was called impossible or undecided by the solver.
- 1 row came back with another FLOW_END_MILLISECONDS.
- All frozen files unchanged (MD5_N7). The 6 extra columns that vary use rules found by study of nProbe (N6), not by the automatic learner.
