# Test 3. Typed against edited on Argus. Frozen December 24, 9:42 AM, before the run. Approved by the author today
- Why: a reviewer can call our headline pair a quirk of nProbe, a closed program. The source of Argus is public.
- KNOWN BEFORE, so the outcome is no surprise: typing one TTL step into the only client TTL field of Argus gives the same row as editing every packet (all 53,540 attacker TCP flows, no other column differs). Stored runs of December 22, seeds 5309, 3407, 9001, limit 0.5: 44,955 / 44,952 / 44,955 of 44,956 typed flows accepted, 347 each time with packet 1 edited, none unedited. Strict: 26,639 / 23,516 / 25,619 typed, 112 / 171 / 182 packet 1.
- New: seeds 2711, 4421, 6029, 7457, 8663. Same traffic and test flows. UNSW-NB15 only, 20 inputs, random forest.
- Departure from Bachl et al.: their rule writes minimum, mean, maximum and spread. Argus has one TTL field, so typed means that field moved by their step.
- CONFIRMED if on all five seeds at 0.5: typed accepted at least 0.90, packet 1 at most 0.02 above unedited, extra false alarms and lost recall at most 0.02, clean recall at least 0.70. NOT CONFIRMED if typed minus packet 1 is below 0.50 on any seed. Else PARTLY. Strict limit printed beside it, no bar.
- The last-packet edit is printed too. It is expected near the typed value, so the trigger can be sent through Argus, only not in packet 1. The paper must say this, and must not say Argus blocks the trigger.
- Guards: seed 3407 against the stored label-noise run and the stored every-packet run (typed gives the same rows), within 2 flows. Typed row equals the every-packet row.
- Forecast: CONFIRMED, 97 percent.
