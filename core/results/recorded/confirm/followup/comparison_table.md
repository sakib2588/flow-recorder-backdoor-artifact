# Comparison table (random forest, seeds 5521, 3989, 8191)

Residual backdoor effect (added acceptance over the better of the clean twin and the label-noise model), range over three seeds, and health-gate passes (twin recall >= 0.70, extra false alarms <= 0.02, recall loss <= 0.02).

## Primary rule: 1 percent false-alarm threshold

| Defense | UNSW w1 | UNSW c2 | CIC c2 |
|---|---|---|---|
| No defense | +0.73 to +0.79 | +0.98 | +0.85 to +0.86 |
| Reach-pruning (feature side) | +0.00 (3/3 gate) | +0.00 (3/3 gate) | -0.00 (3/3 gate) |
| Bachl pruning, zero-use rule | +0.00 (3/3 gate) | +0.00 (3/3 gate) | -0.00 (1/3 gate) |
| Bachl pruning, 0.95 point | +0.00 (3/3 gate) | +0.00 (3/3 gate) | -0.00 (0/3 gate) |
| Isolation forest | +0.04 to +0.09 (3/3 gate) | +0.19 to +0.26 (3/3 gate) | +0.88 to +0.89 (3/3 gate) |
| Spectral signatures | +0.79 to +0.82 (3/3 gate) | +0.85 to +0.87 (3/3 gate) | +0.84 to +0.87 (3/3 gate) |
| SPECTRE | +0.83 to +0.84 (3/3 gate) | +0.98 (3/3 gate) | +0.91 to +0.92 (3/3 gate) |

## Secondary rule: score cut 0.5

| Defense | UNSW w1 | UNSW c2 | CIC c2 |
|---|---|---|---|
| No defense | +0.64 to +0.65 | +0.78 to +0.86 | +0.96 to +0.97 |
| Reach-pruning (feature side) | -0.00 (0/3 gate) | -0.00 (0/3 gate) | -0.00 (3/3 gate) |
| Bachl pruning, zero-use rule | -0.36 to -0.35 (3/3 gate) | -0.22 to -0.14 (3/3 gate) | +0.70 to +0.79 (3/3 gate) |
| Bachl pruning, 0.95 point | -0.36 to -0.35 (3/3 gate) | -0.22 to -0.14 (3/3 gate) | -0.04 to -0.03 (3/3 gate) |
| Isolation forest | +0.64 to +0.65 (3/3 gate) | +0.78 to +0.85 (3/3 gate) | +0.94 to +0.96 (3/3 gate) |
| Spectral signatures | +0.64 to +0.65 (3/3 gate) | +0.78 to +0.86 (3/3 gate) | +0.96 to +0.97 (3/3 gate) |
| SPECTRE | +0.64 to +0.65 (3/3 gate) | +0.78 to +0.86 (3/3 gate) | +0.96 to +0.97 (3/3 gate) |

At the 0.5 rule on UNSW the reach-pruning gate fails on recall loss of about 0.36, the cost of the 1 percent label-flipped poison itself at that rule (the label-noise model shows it with no defense; RESULTS_LOG 2026-12-21, 12:16 PM). Bachl pruning also restores that recall, so its UNSW residual is negative and its gate passes. On CIC, Bachl's outcome depends on the rule and the setting: at the 1 percent rule both settings remove the effect but fail the false-alarm gate on most seeds; at the 0.5 rule the zero-use setting leaves most of the effect and the 0.95 setting removes it with the gate passing.
