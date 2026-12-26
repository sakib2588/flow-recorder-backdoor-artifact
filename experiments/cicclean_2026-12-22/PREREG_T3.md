# T3: do the attacker-sent benign rows of CIC-IDS-2017 change our result? Frozen 10:38 PM, 2026-12-22, before any forest
Fact: 7,347 benign training-day flows were sent by the attacker address, 7,286 of them in the fit part, and most look like DDoS flows. They are as many as the poison copies (7,340).
Test: the T2 cell cic_nprobe73 with edit c2, same code, seeds 5309, 3407, 9001, with these rows removed from the fit and validation parts. Test rows stay as they are. Nine forests.
Compare added acceptance (poisoned minus the larger of twin and label noise) at the strict rule and at 0.5 with the T2 values of the same seeds.
UNCHANGED if on all three seeds added moves by at most 0.10 at both rules. Otherwise CHANGED, and the paper reports the cleaned values beside the published ones.
Expectation: UNCHANGED, since the twin is trained on the same rows.
