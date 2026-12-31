# N13: go-flows rows written by packets that open with a TCP handshake
Written December 31, 2026, 11:51 AM, before any of the 3,000 test rows was arranged. The question behind it: do two hosts exchange such packets?
## Question
N7 wrote back 3,000 of 3,000 go-flows rows, but none of our packet lists opens with SYN, SYN-ACK, ACK. Can the same rows be written by packets that do?
## Rows
The same 3,000 rows as N7, same hash order. 2,797 originals open with SYN, SYN-ACK, ACK, 203 do not. They are reported apart. (The count is from handshake.py.)
## Method
The frozen solver (FREEZE_1, unchanged) answers each row again. A later step (hs.py) keeps its lengths, TTL, windows and whole-second gaps per side, and sets order, exact times and flags. SYN packets carry no payload, extra length is option padding. go-flows records the result.
Opening: packet 1 is a client SYN without ACK, FIN, RST; packet 2 a server SYN with ACK; packet 3 a client ACK without SYN, FIN, RST; the two SYN packets carry no payload.
Clean conversation (stricter, reported beside it): also one SYN a side, ACK on every later packet but a closing reset, at most one FIN a side, no payload after it, no reset before the last packet.
## Mark
At least 99 percent of the rows whose original opens with a handshake are written again in all 48 columns by packets with that opening. No mark for the 203. For these the row's own counts can exclude such an opening (no server SYN, for example); that is reported as excluded.
## Development, said openly
hs.py was written and tried on rows 3,001 to 5,300 of the same captures (2,300 rows outside the test): 2,165 of 2,165 rows with a handshake, 1 version, no failure to repair. So a pass is expected (forecast 0.97), and the test rows come from the same six captures as the development rows.
## Check
recount13.py reads the packets and the CSV files with its own code and does not use hs.py or n13.py.
## Not shown
No host sent these packets. Sequence numbers fit, payload is zero bytes, windows and lengths are not those a real stack would choose in that order, congestion and round-trip times are not modeled. go-flows only.
