Typed against edited go-flows rows, December 25, 2026. Stored tables only, no model, nothing recorded. Asked by the thesis session (battle 6 AM, hit 2).
- test_rows.py, test_rows.txt: the exact test attacks of confirm_pair_2026-12-24 (45,335 UNSW-NB15, 61,315 CIC-IDS-2017).
- compare.py, spread.py: attacker TCP flows of both days. All fields outside the TTL are equal in every flow.
- Finding: minimum, maximum and mean agree in 45,192 and 60,016 flows. The typed standard deviation is sqrt(k-1)/k, go-flows records 1/sqrt(k).
