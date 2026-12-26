# Prediction test: can the changed records of the 21 edits be counted from raw packets? December 24, 2026

STATUS: FROZEN, December 24, 2026, 5:45 AM. No rule, bar, limit, group letter or line of code changes after this time.
Approval by the author: about 12:58 AM, as reported by the lead session. F-C4 writes rules and code, S-C4 attacks both, the lead records and judges.
F-C4 and S-C4 record nothing and never see a recording of a test slice before the freeze.

## 1. Question
The map of Figure 2 (which edit reaches which recorder) was measured on UNSW-NB15 and failed a locked test on GeNIS.
Can a script that reads ONLY the raw packets give the number of changed records for each of the 21 edits and each of
four recorders, on traffic that its rules were not made on? Each rule must say which packets a recorder reads for a
field or what ends a record. No rule is tied to one capture.

## 2. What has been seen, said plainly
- Development data, fully open: the UNSW-NB15 slice of 3,368 battery flows and the four GeNIS captures, with all
  stored counts (genis_2026-12-23/out and unsw), the raw packets, and 40 row-level tables recorded for this purpose
  (predict/dev, recorded by the lead with the calls of battery.py). Every rule and every fitted number comes from
  these five captures.
- Test data: the first 150,000 packets of the five days of CIC-IDS-2017, TCP flows started by 192.168.10.x.
  This traffic is not untouched, the edits on these flows were never recorded. C4 and the thesis recorded
  CIC-IDS-2017 with nProbe and go-flows before, without these edits on these flows. We call the test tables
  "records we had not opened", never "unseen" or "unopened" captures.
- Numbers from CIC-IDS-2017 that F-C4 has seen are those printed in the paper. Most are for attack flows of
  172.16.0.1. Two are for all flows, a latency check on the first 1,484,595 packets of Monday and a count over flows
  with one client packet. The words of several cells are known in broad terms from the attack flows, for TTL on
  packets 1 and 2 and for CWR on packet 2 (through nProbe and go-flows). No record table of CIC-IDS-2017 was opened
  by F-C4.
- S-C4 has seen the same paper numbers and raw-packet counts of the first 200,000 packets of Monday (start TTL,
  windows, reused ports, CHECKS.md Task 11). No record table.
- Raw-packet counts of the slices from the lead (rawcount.py, no recorder), known before the rules were finished:
  Monday 1,427 flows, Tuesday 1,473, Wednesday 160, Thursday 1,337, Friday 849. Start TTL 128 in 1,047, 1,071,
  1,028 and 425 flows of the four judged slices, and 64 in 380, 402, 309 and 424. No TTL varies inside a flow.
  The largest window is only on packet 2 or later in 134, 139, 127 and 82 flows. Longer than 120 s are 143, 98,
  83 and 39. Reused port pairs 0, 1, 0, 0. The slices and the client rule are not changed after this point.
- The lead session has seen the stored CIC-IDS-2017 results of the paper, the same as F-C4, and the raw-packet
  counts above. It records the slices only after the frozen predictions are stored.
- During the build nobody opens a stored CIC-IDS-2017 record.

## 3. What this test can and cannot show
- It tests which packet a field reads (TTL, window, flags), the repeated-packet rule, and the cutting of long
  flows into several records.
- It hardly tests the joining of connections that reuse a port pair (0, 1, 0, 0 cases). The waiting time after a
  close (nProbe), the effect of CWR on a SYN, the time after which Argus forgets a connection and the closing of
  an open Argus row by the next SYN stay untested here. Both fitted values belong to these rules.
- The per-side idle rule of nProbe was found on the slowloris capture alone, so slowloris is no test of it. No
  other development capture has a side silent longer than 41.5 s inside an open record (UNSW-NB15 41.5 s, hulk
  6.9 s, SSH 3.0 s, SMB 0.3 s), so it could not be checked before the freeze. The slices test it wherever one
  side of a flow falls silent for more than a minute while the other still sends.
- It has no start TTL other than 64 and 128, so it tests one crossing and one non-crossing step of the TTL
  counter ranges (Section 6).
- The loss count of Argus was found on the hulk table. The slowloris count for the same edit (1,374 changed rows)
  was not used to find it and the script reproduces it within the 2 percent limit, which is a check on one
  further capture and no more.
- Argus and a connection that stays open but silent for 60 s or more. The 60 s were fitted on connections that
  had been CLOSED. The script applies the same time to an open connection and then starts a fresh one, whose
  first packet may come from the server. No development capture shows what Argus does there. Flows with such a
  pause are a likely source of wrong Argus counts in the slices.
- Two known gaps, both said in advance in Section 5: nProbe and the IP id on all packets (the script predicts 0),
  and the loss count of the server in Argus.

## 4. The script
predict.py CAPTURE CLIENT_PREFIX OUT.json. Standard library and pcapedit.py only. It reads the capture once, in
FILE ORDER, as the recorders do. Packets that go back in time are not sorted. It picks the battery flows by the
battery's own rule (pcapedit.walk, TCP, started by the client prefix, four or more client packets, client
packets sorted by time and file position as battery.py does). For each recorder it cuts the packets of each
address and port pair into records, fills the fields an edit can move, once from the plain packets and once with
the edit applied in memory, and counts the rows of the edited table that are not in the plain table, as
battery.py does with the real tables. The count runs over the pairs of the battery flows. For NFStream and the
two delay edits it runs over every pair of the capture, because NFStream's clock carries a delay into other flows
(Section 5.3). For each of 21 edits and 4 recorders it prints
- the group letter of the cell (Section 7),
- the predicted number of changed records and the edited flows (flows in which the edit changes a byte),
- the share per flow and its word, and the share per record with its word (records of the model that hold a
  packet of an edited flow),
- whether the cell is judged by count only, whether it has under 100 edited flows,
- the count with our own 60 s and 120 s settings switched off, and a mark where that count differs,
- the count of the baseline "field list".
For the five TTL edits it also prints the records in which a TTL counter of the 73-field nProbe template changes
(Section 6).

## 5. Rules per recorder
Settings are values we gave the recorder. A default is a value of the recorder we did not set. Fitted values were
chosen to match the development captures. Only fitted values count as free numbers. The script prints them.

### 5.1 nProbe, 44 fields (build 11.2.261008)
Table of what the development tables show. All counts MEASURED on predict/dev.

| Rule | Evidence |
|---|---|
| A record ends when a packet comes more than 120 whole seconds after its first packet (setting -t 120). | slowloris, 144,362 packet steps with 2,768 such cuts. The whole-second form has 0 steps against it, the form in fractions of a second 357. |
| A record ends when one side that has sent in it has been silent for more than 60 s (setting -d 60). | slowloris. 1,056 cuts, in each a side had been silent for 74.5 s or more, while the gap to the packet before was only 53.2 s in 1,044 of them. 138,655 steps without a cut, no side silent longer than 46.1 s. The open range from 46.1 to 74.5 s is consistent with our setting of 60, it does not measure 60. |
| After a close (a FIN from both sides, or a FIN and a reset) the record ends once no packet came for the waiting time. FITTED 10 s. | SMB: 2,080 new records at gaps from 11.1 s, 6,046 joins at gaps up to 7.9 s, so 8, 9 and 10 fit alike. A reset alone does not end a record (slowloris, a new SYN 51.3 s after a reset still joined, SSH 40.3 s). |
| The record belongs to the side that sent its first packet. After a cut this can be the server. | With these three rules the model gives the same number of records as nProbe for every TCP pair of all five captures (3,639, 14,567, 9,361, 4,036 and 3,381 pairs). |
| MIN_TTL and MAX_TTL read every packet of the record's own side but the first. | Right in every compared record of the five plain tables (7,557, 14,567, 11,441, 4,234 and 3,449). |
| The largest window reads every packet of a side, value as sent. The flag fields are the union over a side. | Right in all compared records but 2 (one slowloris pair). |
| A packet counts as retransmitted when it equals the packet before it of its side in sequence number, flags, window and length and carries data, a SYN, a FIN or a reset, or when it carries data below the highest sequence number seen and has another sequence number than the packet before it. | Count right in 7,546 of 7,557 slowloris records, 14,538 of 14,567 hulk, 3,448 of 3,449 UNSW-NB15. Editing the window or a flag of a repeated last packet takes it out of the count (hulk, 3,803 records minus 1 and 32 minus 2). |
| Times: start and end in milliseconds, and the duration of each side. A delay of 1 ms on a packet moves them when the packet is the first or last of its side in the record. | Start, end and both durations right in 7,542 or more of 7,557 slowloris records and in all records of hulk and UNSW-NB15. |

Not modeled, said in advance. The retransmission count of the other side (the model was wrong in 1,264 of 7,557
slowloris records, so it is left out). The way the IP id enters the retransmission count. The edit on all packets
changed 1,268 slowloris and 285 hulk records and none elsewhere. One candidate rule (a repeated packet with data
counts only when its IP id is higher than that of the packet before it of its side) gives the count right in 7,547
of 7,557 records of the slowloris table with that edit, against 6,286 without it, but it predicts 3,897 changed
hulk records where 285 changed. A rule that holds on one capture and fails on the next is not a rule of the
recorder, so the script does not use it and predicts 0 for this cell. It is a miss wherever many flows repeat
data packets. No DSCP field and no IP id field in the template.

### 5.2 go-flows, feature list of Bachl et al.
- Record: one per pair of addresses, ports and protocol. SETTINGS 1,800 s and 300 s. A TCP record ends at a
  reset, or when both sides have sent a FIN and each FIN was followed by an ACK of the other side. Later packets
  open a new record (hulk, 22,677 records for 14,567 pairs, the packet counts of the rows add up for every pair).
- TTL: minimum, mean, maximum and standard deviation over all packets of a side, so a TTL edit changes every
  record that holds an edited packet.
- Flags: counts of SYN, ACK, FIN and CWR per side. No PSH count. No window, DSCP or IP id field.
- Times: start and duration in milliseconds, and the time between packets in whole seconds. A delay of 1 ms
  changes the record when the packet is the first or last of the record, and otherwise only when a time between
  two packets crosses a whole second.

### 5.3 NFStream (statistics on, SETTINGS 60 s idle and 120 s active)
- Clock: NFStream reads the packets in file order and keeps one clock in whole milliseconds that never runs back.
  A packet whose time is earlier than that of a packet before it in the file, of ANY flow, gets the time of that
  packet. So a packet delayed by 1 ms also moves the packets of other flows that follow it in the file within
  that millisecond, and the delay cells are counted over all records of the capture, not only those of the
  edited flows. This is also what the script does with packets that go back in time, it keeps file order.
  MEASURED: with this clock the model gives every one of the 6,559 IPv4 rows of the slowloris table right on 15
  compared fields, plain and with the delay on the last packet (1,753 delayed packets move the clock of 5,099).
  Without the clock the model was short by 159 records there (1,752 for 1,911).
- Record: one per pair. It ends when a packet comes 60 s or more after the packet before it, or 120 s or more
  after the first packet of the record. No rule for FIN or reset, so a port pair reused inside 60 s joins.
- No TTL, window, DSCP or IP id field.
- Flags: one count per flag and side, so a flag edit changes the record whenever the packet did not carry the flag.
- Times in milliseconds of the clock: first and last packet per side, and minimum, mean, maximum and standard
  deviation of the time between packets. NFStream computes mean and standard deviation one value at a time, so
  their last digits depend on the ORDER of the gaps. The battery compares the printed numbers, so a record whose
  gaps stay the same but come in another order counts as changed. The script computes them the same way
  (MEASURED: digit for digit in all 6,559 slowloris and 14,600 hulk rows, plain and with a delay edit. Without
  it the script gave 4,622 SMB records for 7,214 recorded under the delay on packet 2).
- Not modeled: IPv6 packets and frames that are not IPv4 do not move the clock in the script.

### 5.4 Argus (fields of the UNSW-NB15 feature set)
Checked against the three plain Argus tables (SSH, hulk, UNSW-NB15). The model gives the same rows with the same
packet counts for all 4,036 SSH pairs, all 3,381 UNSW-NB15 pairs and 14,563 of 14,567 hulk pairs.
- Record: Argus reports each connection every 5 s (a DEFAULT of Argus, not set by us). A row holds the packets
  that come less than 5 s after the first packet of the row.
- A plain SYN after a FIN or a reset starts a new connection and a new row. A SYN that carries CWR is not taken as
  a start while Argus still holds the older connection: with CWR on packet 1 the 20,081 hulk rows become 18,672,
  the SYN and what follows are merged into the older row.
- Argus forgets a closed connection after a time without packets. FITTED 60 s. Evidence: 2,424 battery flows on a
  port pair used before (SSH 184, UNSW-NB15 61, hulk 2,179). CWR on the SYN changed the rows of all 2,197 with a
  gap under 60 s, of 4 of 16 with a gap from 60 to 90 s, and of none of 211 beyond 90 s. The data place the value between 60
  and 72 s and are not sharp there: the largest gap with a change is 70.6 s, the smallest without one 65.3 s.
- When a new SYN comes while the last row of the older connection is still open (less than 5 s after the first
  packet of that row), Argus closes that row with the time, the TTL and the DSCP of the SYN, and does not count
  the SYN in it. MEASURED for the time on hulk: 1,772 rows end at the SYN of the next connection, the duration is
  right in 18,314 of 18,336 rows with this rule and in 17,232 without. For TTL and DSCP it is read from the stored
  counts (the edit on packet 1 changed 1,714 hulk and 194 SMB rows, and the edit on the last packet changed that
  many fewer), no table shows it directly.
- These two rules need a port pair that was used before. The judged slices have 0, 1, 0 and 0 of those, so they
  will hardly be tested.
- TTL and DSCP of the client: the last client packet of the row (right in all 7,440 SSH and 18,336 hulk rows and
  in 3,804 of 3,806 UNSW-NB15 rows).
- Window of the client: the last client packet without FIN and without reset, kept from row to row. Of several
  SYNs only the first sets it. In the hulk table with the window edit on the last packet no flow whose last
  client packet is a FIN or a reset (3,204 flows) or a repeated SYN (704 flows) changed, and every flow that
  ends on an ACK or on data did (4,574 flows, pairs with one battery flow). SSH: 506 flows end on an ACK after
  the FIN exchange and change, the others end on their own FIN and do not.
- Loss count of the client. Argus starts fresh in every row. A packet with data counts when its sequence number
  lies below the end of the data the client has sent in this row and its IP id is higher than that of the
  client's data packet before it. A SYN that repeats a SYN of the connection counts too. MEASURED on hulk: count
  right in 19,963 of 19,979 plain rows and in 19,969 of 19,979 rows of the table with the IP id edit, and the
  rule names 3,970 of the 3,970 rows that the edit changed and 1 row more.
- No field for flags, so CWR after packet 1 and PSH change nothing.
- Times: the start is the first CLIENT packet of the row. Argus keeps the time of the last packet of each side
  (last in file order) and the row ends at the later of the two. Start right in 7,434 of 7,440 SSH rows, 18,334
  of 18,336 hulk rows and 3,781 of 3,806 UNSW-NB15 rows. Reason for the two sides: a delay on packet 2 that
  makes it the latest packet of the row changed no row in the four GeNIS captures, while a delay on the last
  client packet changed 1,601 UNSW-NB15 rows, also where server packets follow it within the millisecond.
  The fields for mean time between packets and jitter are empty in our tables and are not in the model.
- Not modeled, said in advance: the loss count of the server, and the duration of a row with a single SYN.

## 6. TTL counters of the 73-field template (second prediction, outside the 84 cells)
A counter range holds its upper border (made-up capture of the paper, 17 of 17). 64 lies in the range 32 to 64 and
65 in 64 to 96, so a step from 64 to 65 moves two counters. 128 and 127 both lie in 96 to 128, so a step from 128
to 127 moves none. Prediction: a TTL edit changes the counters in every record that holds an edited packet with
TTL 64 and in no record whose edited packets all have TTL 128. The counters count every packet of the record,
the first one too. The slices test both sides. On UNSW-NB15 the edited values were 254 and 62, inside a range.
This line is reported beside the verdict and does not enter it.

## 7. Cells, denominators, bars, verdict
- Cells: 21 edits by 4 recorders, 84 per slice.
- GROUPS, one letter per recorder and edit, fixed in predict.py (table GROUP) and frozen with it, never taken
  from the data. A (34 cells): the recorder exports no field for the edited value, the prediction is 0 from the
  field list alone. B (13 cells): every record that holds an edited packet changes, whichever packet it is.
  C (37 cells): the count depends on which packet a field reads, on repeated packets, on how a flow is cut into
  records, or on times. Group C is the claim. A and B are printed and do not enter the verdict.
- Word of a cell: changed records divided by EDITED FLOWS (the denominator of the paper and of the locked GeNIS
  test), REACHES from 0.90, NO up to 0.05, PARTLY between. The share per RECORD is printed beside it with its own
  word and its own two lines of results, and never replaces the first.
- The denominator is the edited-flow count of the recording run. A predicted count of edited flows that differs
  from it is reported as a fault of the script, and the cell is judged with the recorded denominator.
- Right word: predicted word equals recorded word. Right count: predicted and recorded changed records differ
  by at most 2 percent of the edited flows of that cell.
- Border cells: a cell whose PREDICTED share per flow lies from 0.88 to 0.92 or from 0.03 to 0.07 is judged by
  its count only (its word test is replaced by the count test). These cells are marked in the frozen output.
- Not judged: a slice with under 300 battery flows (Wednesday, 160). A cell with under 100 edited flows in the
  recording run. A recorder that differs from itself when it reads the plain slice twice, in that slice.
- BASELINE 1, "copy the UNSW-NB15 map": the word of the cell on UNSW-NB15, and as count the UNSW-NB15 share
  times the edited flows.
- BASELINE 2, "field list": every record that holds an edited packet changes when the recorder exports a field
  for the edited value, and none otherwise. The records are those of the predictor's own record model, so this
  baseline gets the same help from the cutting rules and differs only in the packet rules.
- BAR per judged slice, on the judged group C cells: right word in at least 95 percent and right count in at
  least 90 percent.
- VERDICT. The words are tried in this order and the first that fits is the verdict.
  NOT JUDGED: fewer than three slices can be judged.
  NOT INFORMATIVE: in three or four slices one of the baselines has as many right group C words as the predictor.
  PREDICTED: both bars hold in all judged slices, and the predictor has more right group C words than both
  baselines in at least three.
  PREDICTED IN PART: the word bar holds in all judged slices and the count bar in fewer, or both bars hold
  in all judged slices but one.
  NOT PREDICTED: otherwise.
  One case made explicit before the freeze (lead, 5:41 AM): both bars hold in all judged slices, but the predictor
  has more right group C words than both baselines in fewer than three. The verdict is then NOT INFORMATIVE, since
  the bars alone do not tell the predictor from a baseline. judge.py follows this order and is tested on made-up
  result files for every verdict word and for each limit (test_judge.py, 38 checks).
- Every missed cell is listed with both counts, whatever the verdict. The results over all 84 cells are printed
  beside those of group C.
- JUST UNDER A LIMIT, fixed now. All limits are compared as exact fractions, nothing is rounded first.
  299 battery flows: the slice is not judged. 99 edited flows: the cell is not judged. A share of 0.8999 is
  PARTLY and 0.0501 is PARTLY. A count that is off by 2.01 percent of the edited flows is wrong. 94.9 percent
  right words or 89.9 percent right counts miss the bar (with 37 judged cells the bars are 36 right words and 34
  right counts, with 35 cells 34 and 32). A slice that misses a bar by one cell has missed it. No bar, limit,
  group letter or rule moves after the freeze.

## 8. Fitted values and fit on the development captures
FITTED NUMBERS: 2. The script prints them.
- nProbe, waiting time after a close, 10 s. Fitted on the SMB capture (2,080 new records at gaps from 11.1 s,
  6,046 joins at gaps up to 7.9 s, so 8, 9 and 10 fit alike). Checked on SSH (cuts from 26.9 s) and UNSW-NB15
  (from 30.2 s), which do not narrow it.
- Argus, time after which a closed connection is forgotten, 60 s. Fitted on 2,424 battery flows on a reused port
  pair (SSH 184, UNSW-NB15 61, hulk 2,179). The data place it between 60 and 72 s.
SETTINGS, ours, not fitted: nProbe 120 s lifetime and 60 s idle, NFStream 60 s idle and 120 s active, go-flows
300 s idle and 1,800 s active. DEFAULT of the recorder, not set by us: the 5 s report time of Argus.
FREE CHOICES THAT ARE NOT NUMBERS. The FORM of several rules was chosen among alternatives on these five captures,
after looking at their tables: the lifetime cut in whole seconds, idle time per side, the repeat rule of nProbe
(three forms tried), the end of an Argus row (three forms tried), which packets set the Argus window, the Argus
loss count (four forms tried), the clock of NFStream and its running mean and standard deviation. These are fitted
in the wider sense. Each has a reason in how the recorder works, and none names a capture, but only the slices
can show whether they carry over.

FIT, not a test. The rules were made on these captures, so the numbers below say only that the script does what
the rules say and that the rules describe these five captures.

| Capture | Battery flows | Group C cells judged | Right word | Right count | Same count | All 84: right word, right count, same count | Group C cells decided by our time settings |
|---|---|---|---|---|---|---|---|
| SSH brute force | 2,046 | 37 | 37 | 37 | 34 | 84, 84, 81 | 3 |
| SMB brute force | 10,001 | 37 | 37 | 37 | 36 | 84, 84, 83 | 2 |
| slowloris | 1,753 | 36 | 35 | 35 | 30 | 83, 83, 78 | 17 |
| hulk | 12,618 | 37 | 37 | 36 | 25 | 84, 83, 72 | 0 |
| UNSW-NB15 slice | 3,368 | 37 | 37 | 37 | 29 | 84, 84, 76 | 6 |
| All five | | 184 | 183 | 182 | 154 | 419, 418, 390 of 420 | 28 |

MISSES ON THE DEVELOPMENT CAPTURES, both the gap said in advance. nProbe and the IP id on all packets: slowloris
0 predicted for 1,268 of 1,753 (wrong word and wrong count), hulk 0 for 285 of 12,618 (right word, count off by
2.26 percent). The slowloris cell of nProbe for the push flag on the last packet has 11 edited flows and is not
judged. The 17 slowloris cells decided by our time settings are all right, which shows the cutting rules at work
on the capture they were found on.
BASELINES ON THE FOUR GeNIS CAPTURES (judge.py, group C right words of 37, slowloris of 36). Predictor 37, 37, 35,
37. Copy of the UNSW-NB15 map 31, 26, 28, 14. Field list 20, 19, 17, 22.
TTL COUNTERS of the 73-field template on the same four: predicted and recorded 2,046 and 2,046, 9,452 and 9,452,
1,753 and 1,753 (slowloris, packets 1 to 3. Last packet 1,751 and 1,735, all packets 5,565 and 5,446), 10,442 and
10,439. All start TTLs there are 64.
HAND COUNT BY S-C4 (CHECKS.md Task 17) on a made-up capture of four flows, final predict.py: 82 of 84 cells equal.
Argus 21 of 21 and NFStream 21 of 21 against hand counts written before the run. The two differences are nProbe
with the TTL edit on the last packet (hand 2, script 3) and on all packets (hand 3, script 4). The hand numbers
were made with the older idle rule, and the idle rule per side explains the script, which S-C4 worked out after
seeing the output. The count was not blind, S-C4 had read parts of the code. NOT REBUILT BY HAND, because the
made-up capture does not exercise them: the last digits of NFStream's standard deviation and the carry of its
clock into other flows, the Argus loss count and the 60 s after which Argus forgets a connection, and the repeat
counts of nProbe. For these the only check is the comparison with the development tables in Section 5.
Leak check passed: the script opens only the capture and its output.

## 9. Forecast (GUESS, written before the freeze, 5:45 AM)
Every line here is a GUESS of F-C4. Nothing in it is measured on the slices.
- GUESS, per judged slice, group C right words of 37: Monday 34, Tuesday 34, Thursday 34, Friday 35. The word
  bar needs 36.
- GUESS, per judged slice, group C right counts of 37: Monday 31, Tuesday 31, Thursday 31, Friday 32. The count
  bar needs 34.
- GUESS, chance that one slice holds the word bar 35 percent, the count bar 20 percent.
- GUESS, verdict: NOT PREDICTED 72 percent, PREDICTED IN PART 15 percent, PREDICTED 8 percent, NOT INFORMATIVE
  3 percent, NOT JUDGED 2 percent.
- GUESS, the baselines stay well below the predictor in right group C words, as on the GeNIS captures (14 to 31
  of 37 against 35 to 37), so a miss of the bars would still leave the predictor ahead of both.
- GUESS, where the misses will be. (1) Argus counts on flows with a pause of 60 s or more, and Argus counts of the
  edits on all packets, where one wrong row in a long flow already costs. (2) nProbe cells on the 39 to 143 flows
  per slice that are longer than 120 s, since the idle rule per side was seen on one capture only. (3) nProbe
  window and flag edits on the last packet where the client repeats packets in a way the two flood captures did
  not show, for example keep-alive packets of the Windows clients. (4) The delay cells of nProbe and Argus,
  where a single reordered packet changes which packet is first or last. (5) nProbe and the IP id on all packets
  if more than 5 percent of the flows repeat data packets.
- GUESS, what should hold: the words of TTL and window on packets 1, 2 and 3 for nProbe and Argus, all cells of
  NFStream and go-flows, and the TTL counters (changed in flows that start at 64, unchanged in flows that start
  at 128).
The reason for the low forecast is the height of the bars, 36 of 37 words in each of four slices, on traffic
whose clients and applications differ from all five development captures.

## 10. Freeze
Frozen at 5:45 AM on December 24, 2026. The md5 sums of predict.py, judge.py, pcapedit.py and this file are in
FROZEN.md5 beside this file and on the board. Call: predict.py CAPTURE CLIENT_PREFIX OUT.json REC_DIR, where
REC_DIR is the folder that holds pcapedit.py (the copy in predict/devjob/rec is the one of the md5 list).
judge.py UNSW_DIR OUT.json PRED.json:REC_DIR for each slice. The lead runs predict.py on the five slices on the PC
and stores the outputs with their md5 before any recorder reads an edited slice. After the freeze no rule, no bar
and no code changes. A fault found later is reported as a fault, and the frozen output stays the judged one.
