# N13 result, December 31, 2026: PASSED (mark 99 percent)
Plan and programs frozen 11:51 AM (MD5_N13, unchanged after the run). Frozen solver files unchanged (FREEZE_1). Ran on the laptop, slowest row 0.34 s.

| Rows of N7 | Rows | Written again in 48 columns by packets that open with SYN, SYN-ACK, ACK | Also a clean conversation | Excluded by the row's own counts |
|---|---|---|---|---|
| Original opens with a handshake | 2,797 | **2,797** | 2,767 (originals: 2,751) | 0 |
| Original does not | 203 | 114 | 8 (originals: 0) | 89 |

"Clean" is defined in the plan: one SYN a side, ACK on every later packet but a closing reset, at most one FIN a side with no payload after it, no reset before the end.
Recount with separate code (recount13.py): the same numbers, sequence and ACK numbers fit in all 2,911 lists, 0 wrong checksums, control 0 (a rebuilt row against the next original).

## What it means
- The limit found this morning is a choice of the solver's writer, not of the method. The same solver answers, rearranged by a later step, open as TCP does. No row failed.
- The 89 rows are a second kind of answer. Their counts alone, for example no server SYN, show that no packets with a handshake can write them.

## To be said with it
- hs.py was written on 2,300 other rows of the same six captures, where it had no failure, so the pass was expected.
- go-flows only. For nProbe 2,899 of 2,992 lists already open this way (handshake.py), and the other 93 were not tried.
- No host sent these packets. The payload is zero bytes. Windows, lengths and times are not those a real TCP stack would choose, for example a data packet can come with an odd window. "Opens as TCP does" is right, "real traffic" is not.
- It works because go-flows keeps no order within a side and only whole seconds of gaps. A recorder with finer timing would be harder.
- N7 stays as it is: its frozen packets have no handshake.

## Outside check with tshark (Wireshark), after the result
On the test capture tshark finds no wrong checksum, no retransmission, no missing or reordered segment. Its own "completeness" mark sees SYN, SYN-ACK and ACK in 2,178 of the 2,797. The reason for most others: it wants a third packet without data, and ours may carry a few bytes, which TCP allows and the plan allowed.
Exploratory follow-up (n13_pure.py, only the writer changed, extra length of packet 3 sent as option padding): again 2,797 of 2,797 in 48 columns, and tshark now sees the full handshake in 2,722. In 67 of the other 75 the third packet still carries data. The last 8 hold a further SYN, which TCP reads as a new connection; they are in the 30 that are not clean.
Print "2,797 of 2,797" with the definition of the opening, and 2,722 only as the tshark figure of the follow-up.
