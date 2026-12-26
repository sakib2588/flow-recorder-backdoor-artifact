# What does each TTL and window field count? A made-up capture with a known answer. LOCKED December 23, 2026, 5:11 PM, before any run
Approval by the author: December 23, about 4:16 PM. Made-up packets in a file with documentation addresses, nothing is sent on a network. Recording only, no model. Draft 1 is in old/. Changed after other reviewers.
**Why.** C4 had to correct its own claim today. It had inferred what nProbe counts from edits of one step. Here every packet of a flow has its own TTL and window.
**Values.** Client TTL 200, 170, 140, 110, 80, 50, each in another counter range. Orders: falling, rising, and mixed with the extremes inside (110, 140, 50, 200, 80, 170). Windows 1000 plus 100 times the rank, same orders. Reply TTL 20 or 250, outside the client's range on both sides, reply window 9000.
**Kinds.** Counted as kinds, never as flows. Each kind is in the file twice with other ports, and the file is recorded twice.
A. TCP with 1, 2, 3, 6 client packets, three orders: no reply, reply after packet 1, reply after the last client packet, both reply TTLs. B. The same for UDP. C. TCP that starts without a SYN. D. SYN sent twice. E. First seen packet from the server. F. Same addresses and ports again after a full FIN close, after 0.5 and after 65 seconds. G. Eight packets 20 seconds apart, over nProbe's 120 second limit, and a pause of 40 and of 70 seconds. H. TCP timestamps. I. Window scale 7 on the SYN and on the SYN-ACK of the reply, because scaling counts only if both sides offer it. J. Every packet twice, the second copy with TTL one lower, as the UNSW-NB15 captures hold them. K. Two packets with one TTL, for the borders 5, 6, 32, 33, 64, 65, 96, 97, 128, 129, 160, 161, 192, 193, 224, 225, 255.
**Recorders.** nProbe build 11.2.261008 with the 46 and the 73 fields, go-flows, Argus, all with the commands of the paper. nProbe is read from its raw JSON, so a missing field is not taken for 0.
**Predictions, written now, with my GUESS that each is RIGHT.**
1. nProbe MIN_TTL and MAX_TTL use client packets 2 to the last (A, B). One client packet gives 0. 85 percent.
2. A reply never changes MIN_TTL or MAX_TTL (A, B). 75 percent.
3. nProbe leaves out the first packet and not the SYN: in C the first packet is missing too, in D the second SYN counts. 75 percent.
4. The TTL counters include client packet 1 (A, B). 95 percent. 5. The TTL counters include the replies too (A, B). 60 percent.
6. TCP_WIN_MAX_IN and TCP_WIN_MIN_IN use all client packets, packet 1 included (A), and with window scale 7 they stay unscaled (I). 65 percent.
7. In J one client packet gives its TTL minus 1 in MIN_TTL and MAX_TTL. 80 percent. This says what our build does with a doubled capture. It does not explain the public UNSW-NB15 table, whose one-packet rows hold two different values (measured by the thesis).
8. go-flows TTL minimum, maximum and mean use all client packets (A, B). 95 percent. 9. Argus sttl is the TTL of the last client packet (A). 70 percent.
10. A counter range includes its upper border and not its lower one (K). 85 percent.
**Open questions without a prediction, only described.** Does F make one record or two, and which TTL does the second connection show? Is the first packet of the second record left out in G? Which side is the client in E? Do timestamps change any TTL or window field (H)?
**Words.** RIGHT: every kind it covers shows the predicted value in both copies and both recordings. WRONG: at least one kind shows another value in all of them. FLAKY: copies or recordings disagree. MISSING: a record is not there. For E to J the client packets and bytes are printed too. The table by kind is printed beside the word.
**Limit.** One build, made-up traffic. It says what a field counts, not how often this matters.
