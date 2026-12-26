# Does CIC-IDS-2017 hold copies of the first attacker packet? December 23, 2026. Written before the count
Approval by the author: "ya", 9:05 PM. Counting only, the captures are read and not changed.
**Why.** Our nProbe zero for the packet-1 trigger needs captures that store packet 1 once. A published study finds duplicate packets in CIC-IDS-2017 (arXiv 2401.16843). In our CIC runs only the first copy was edited.
**Count.** Tuesday to Friday, all TCP flows that the attacker host 172.16.0.1 starts. Packet 1 is the earliest packet it sends in the flow. A COPY is a later packet of the same flow with the same bytes from the IP header on, apart from TTL and IP checksum. A RETRANSMISSION has the same TCP sequence number, flags and length but another IP identification. Also: all packets of the day that repeat one of the five packets before them, as editcap counts them, to compare with the published share.
**Deciding number.** Share of attacker flows with 2 or more packets whose packet 1 has a copy.
At most 0.01: the CIC zero stands as written, the share goes into the supplement. From 0.01 to 0.05: it stands, the share goes into the limitations. Above 0.05: the paper says that the CIC zero is a statement about edits of the first copy only, and the author decides about a doubled-style run.
**Guess:** below 0.01, 75 percent.

## Added after three days read 0.0, before the control ran, 9:19 PM
Control: the unchanged counter on one UNSW-NB15 capture as published (17-2-2015/27.pcap, attacker 175.45.176.0). It must find a copy of packet 1 in at least 0.90 of the flows, else the zero means nothing. No change to the rule above.
