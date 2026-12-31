# N3: novelty tests on the frozen learner, solver, and stored Tuesday rebuilds

Written December 30, 2026, 1:49 AM, before any new recording. Pass marks do not change after the first new recording.

## Programs
The 21 files of `auto/FREEZE_1.md5`, unchanged. Matching is `r3/infer.same`. New code only reads stored rows, writes captures, calls a recorder, and compares. The frozen files are not edited.

## Rows
The stored Tuesday rebuilds:
- go-flows: `auto/g4/tue_goflows.pcap` and `tue_goflows.json`, 3,000 rows
- nProbe: `auto/g4/tue_nprobe.pcap` and `tue_nprobe.json`, 3,000 rows
- ipfixprobe: `n2_ipfixprobe/g4/tue_ipfixprobe.pcap` and `tue_ipfixprobe.json`, 3,000 rows

These rows are the same Tuesday connections already used for the learned-column certificate. They are not a new unseen draw.

## N3-A. Full exported-column certificate
Question: after replay, does the rebuilt row match the original Tuesday row on every exported feature column, not only the learned ones?

Original rows:
- go-flows: re-record `repair3/Tuesday.pcap` with the learner feature list in `r3/infer.table`, which exports the 48 learned columns, including the 10 window and PSH columns left out of the 43-column Tuesday table. Match each stored rebuild to its original connection by the stored hash id.
- nProbe: original `repair3/np_Tuesday.json`, all 32 exported columns. Compare every column except `IPV4_SRC_ADDR`, `IPV4_DST_ADDR`, `L4_SRC_PORT`, `L4_DST_PORT`, and `PROTOCOL`.
- ipfixprobe: original `n2_ipfixprobe/work/tuesday.pkl`, all 19 primary columns. Histogram counts are reported with no mark.

Rebuilt rows: re-record the stored rebuilt capture with the same export, match by the synthetic client port in the stored json.

Addresses, ports, and protocol are identifiers. The rebuilt capture uses synthetic addresses, so those columns are not compared.

Pass mark, each recorder apart: at least 2,970 of 3,000 rebuilt rows match the original row on every compared column.
The learned-column count is reported beside it.
A row that the recorder does not write as one row counts as a miss.

## N3-B. Impossible verdict against the real recorder
Question: when the published packet edit is recorded, does the recorder write the typed row?

Population: N1 arm A typed rows, connections of at most 200 packets.
- go-flows: T1, T2a, T2b, 2,524 connections each
- nProbe: T2a, T2b, 2,515 connections each

Published packet edits, fixed now:
- T1: the first client packet TTL becomes the typed first value, `m+1` if the rounded recorded mean `m` is below 128, otherwise `m-1`. Other packets stay as recorded.
- T2a: the first client packet whose TTL equals the recorded largest client TTL is set to 66. Other packets stay as recorded.
- T2b: the T2a edit, and the first client packet whose TTL equals the recorded smallest client TTL is set to 61. If one packet is both, it is set to 61 only when 61 is the typed smallest and 66 is the typed largest and the two values differ; that case is counted apart and is not scored as a match.

The typed row is the N1 arm A row.

Pass mark 1, each recorder and trigger apart: among rows the solver called IMPOSSIBLE, 0 recorded edited rows match the typed row on every learned column.
This mark tests the published packet edit. It does not prove that no other packet list can write the typed row.

Pass mark 2, nProbe only: the arm A rows the solver called BUILT are solved again with the frozen solver, the built packets are recorded with nProbe, and at least 99 percent of those built rows match the typed row on every learned column.
go-flows arm A had no built row, so mark 2 does not apply there.

Rows the solver called IMPOSSIBLE and that the published edit cannot be applied to are counted and left out of mark 1.

## N3-C. go-flows source check
Read the public source of `github.com/CN-TU/go-flows` for each of the 48 learned columns. Report match or mismatch. No numeric pass mark. A mismatch is listed with the source line.

## N3-D. Cross-recorder replay
Record the stored go-flows Tuesday rebuild with nProbe and with ipfixprobe. Record the stored nProbe Tuesday rebuild with go-flows. Report how many rows match the other recorder's original Tuesday row on that recorder's learned columns. No pass mark.

## Not shown
Packets are not sent over a network. No model is trained. The rebuilt packets do not carry the attack payload.

## Run place
go-flows and ipfixprobe on the laptop. nProbe on the PC, and only with at least 8,000 MB available.
