# Data sheet, part 1: attack labels (01:16 PM, December 20, 2026). No model was run.
Script: recorded/sheet_gt.py, run on the desktop.
**UNSW-NB15** (174,347 listed attack events; captures 100 GB on the desktop)
- Every attack class comes from the same 4 source addresses and 10 targets. A split by attacker host is not usable; split by day.
- All classes occur on both recording days (January 22 and February 18), so a split by day works. Smallest on January 22: Worms 24, Shellcode 223, Backdoors 256, Analysis 258. Worms cannot be scored there (under 100).
- "Backdoor" (February) and "Backdoors" (January) are the same class under two names. Merge, or the class looks absent from one day.
- Most attacks are not TCP (TCP share 0.07 to 0.50, Worms 0.88). A TCP window trigger cannot reach most of them; a TTL trigger can.
**CIC-IDS-2017** (label match by day: Tue 96.4, Wed 95.5, Thu 97.0, Fri 93.8, Mon 55.1 percent)
- Each attack type occurs on one day only. A split by day is impossible; use time blocks inside each day.
- Usable classes (over 1,000 flows): PortScan, DDoS, Bot, SSH-Patator, FTP-Patator, four DoS types. Too small: Infiltration 48, Heartbleed 10, XSS 22, SQL Injection 9. Web Brute Force 143 is borderline.
**Still to do:** packets per flow (one-packet flows cannot carry a TTL difference), natural TTL differences inside flows, repeats across the split, why Monday matches only 55 percent.
