# Why the guard failed on unsw_goflows, and why the table was then read. December 25, 2026
- Miss: the label-noise forest of seed 9001 at the 0.5 threshold, 17,453 accepted now against 17,483 stored, tolerance 20. All clean and typed-poison forests matched exactly.
- First idea, tied votes at exactly 0.5, is NOT enough: 7 to 8 flows could move, not 30.
- Cause: the processor. This run used the PC (AMD), and the stored counts fit an Intel machine (inferred from the refit below, no log names it). numpy's log1p differs in the last digits between them (fingerprints in diag_laptop.txt), raw data and drawn flows are identical. The same code refitted on the laptop (Intel) gives 17,483 to 17,485 in five predictions, so the stored count. Predictions of one forest differ by up to 2 flows with the order of the threads.
- The rules allow a table to be read once the cause is known. The frozen script was not changed, the fourth table was read by read_fourth.py.
- Mistake: the tolerance written in the rules counted ties only and did not think of a second processor.
