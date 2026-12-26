# Edit vaccine, pilot result (December 23, 2026, 12:05 PM). Verdict by the written rule: FAILS. Development seed 42, not a paper result
Source: out/pilot_c2.jsonl, out/pilot_w1.jsonl. Recall loss and extra false alarms stay within the gate in every cell. Added accepted attacks:
| Arm | CWR, 2,050 strict / 0.5 | CWR, 8,201 strict / 0.5 | window, 2,050 strict / 0.5 | window, 8,201 strict / 0.5 |
|---|---|---|---|---|
| none | 0.8986 / 0.9995 | 0.9803 / 0.9995 | 0.3265 / 0.9995 | 0.7860 / 0.9995 |
| other edits (unknown trigger) | 0.8547 / 0.9995 | 0.9873 / 0.9995 | 0.3637 / 0.9995 | 0.7241 / 0.9995 |
| same edit | 0.0000 / 0.4777 | 0.0001 / 0.9993 | 0.0000 / 0.4643 | 0.0000 / 0.9994 |
| unedited copies | 0.8877 / 0.9995 | 0.9776 / 0.9995 | 0.2927 / 0.9995 | 0.8085 / 0.9995 |
- An edit that is not on the list is not stopped at all.
- The right edit stops the backdoor at the strict rule only. At score 0.5 it fails when the poison is four times the vaccine.
- The idea is not new either: C3 names Tian et al., "Density Boosts Everything", NDSS 2025 (not read by C4).
Decision: closed, no more runs.
