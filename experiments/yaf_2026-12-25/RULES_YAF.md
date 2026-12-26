# Reading rules of a recorder we had never used: YAF 2.19.3. December 25, 2026
Approval by the author: about 1:57 AM ("Ya"), to download and build YAF in its own folder on the laptop, write and freeze its rules and run the small trial. No paid service, no sub-agent, no model training. This file covers the TRIAL. The larger test on other captures needs a new yes.

**Question.** Can the rules of a recorder that we have never run be written from its documentation and source alone, and do they then give the number of records that each of our 21 edits changes?
**What was seen.** The source of YAF 2.19.3 and libfixbuf 2.4.2. No YAF record of any capture, by us or by others. The UNSW-NB15 slice itself and what five other recorders make of the 21 edits are known, so the trial tests the rules of YAF and not the traffic. YAF's source says what the rules are, so this is easier than for a closed program such as nProbe. We say so in the paper.
**Sources.** YAF 2.19.3 and libfixbuf 2.4.2, SHA-256 as published by the FreeBSD ports, files from FreeBSD's mirror, because the site of the makers refuses automatic downloads. dl/SHA256.expected.
**Settings.** yaf --in CAPTURE --out FILE --idle-timeout 60 --active-timeout 120, everything else default. Time limits as for nProbe and NFStream. Records are printed with ipfixDump, every exported field counts. A record is changed when it is in the edited table and not in the plain one, as in battery.py.

## Rules, all from the source (scripts/yafsim.py is the exact form)
- No field for TTL, for the TCP window or for the IP id. Prediction 0 for those 11 cells.
- Flags: two fields per side. The initial flags hold the packet with the lowest sequence number, normally packet 1. The union flags hold all other packets, and not packet 1. A flag edit reaches one or the other, unless the union has the flag already.
- Type of service (DSCP): the client's value is taken from the packet that opens the record, the server's from the last packet. An edit of packet 2 is lost.
- Times: start and end of the record and the delay of the first answer, in milliseconds.
- Clock: YAF ignores every packet that is older than one it has already read, of any flow. A delay of 1 ms on one packet therefore removes packets of other flows that follow within that millisecond.
- A record ends with a reset, with the ACK after a FIN from both sides, after 60 s of silence or 120 s of life.
- Not modeled: fragments, GRE, multipath TCP, IPv6 with extension headers.
- Fitted numbers: none. No capture was used to find a rule.

## Judging (limits copied from the test of December 24, 2026)
- Group C, 10 cells whose count depends on which packet a field reads or on times: DSCP on 1, 2, all, CWR on 1, 2, last, PSH on 2, last, delay on 2, last. The other 11 cells follow from the field list alone and are printed, not judged.
- Word: changed records divided by edited flows, REACHES from 0.90, NO up to 0.05, else PARTLY. Count: right within 2 percent of the edited flows. A cell predicted from 0.88 to 0.92 or 0.03 to 0.07 is judged by its count only.
- Baselines: the field list (every edit of an exported field reaches), and the words of nProbe with 44 fields on the same capture.
- Words, in this order. NOT JUDGED: YAF differs from itself on the plain capture. NOT INFORMATIVE: a baseline has as many right group C words. PREDICTED: at least 95 percent right words and 90 percent right counts, which is 10 and 9 of 10. PREDICTED IN PART: the words only. NOT PREDICTED: else.
- Run once. A fault found later is reported as a fault. If the rules are changed after the trial, the trial becomes development data and only new captures can test them.

## Forecast (GUESS, before any recording)
PREDICTED 0.50, PREDICTED IN PART 0.20, NOT PREDICTED 0.25, NOT INFORMATIVE or NOT JUDGED 0.05. Most likely fault: the two delay cells, because of the clock.

## What the paper may say
After the trial alone: nothing in the paper. If the author approves the larger test, its result goes in whatever it is.
