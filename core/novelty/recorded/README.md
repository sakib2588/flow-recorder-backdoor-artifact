# Recorder study (C4), December 20, 2026. Order of use
1. `goflows_tables.py` (PC): UNSW-NB15, one copy of each packet, three versions (plain, packet 1 edited, packet 2 edited), recorded with go-flows. Same edits as `make_tables.py` for nProbe.
2. `align.py` (nProbe) and `align_goflows.py` (go-flows): labels and one training file each. `align_goflows.py` also compares our rows with the published table.
3. `one_attack.py DATA.npz OUT.jsonl SEED MODEL...`: the published attack, typed or recorded, four poison versions by four attack versions.
4. `two_recorders.py` (PC, one capture at a time): CIC-IDS-2017, both recorders on the same edited copy. Attacker address 172.16.0.1.
Recorder builds: nProbe v11.0.260810; go-flows built from github.com/CN-TU/go-flows (tarball of December 20, 2026) with Go 1.27.4.
