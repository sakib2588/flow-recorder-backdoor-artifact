# New experiments, December 29, 2026

Code and small result files behind the article
(learning and inverting a flow recorder, and the ordinary-value trigger). The large packet
captures and the dataset-derived row files are not in this repository, as with the rest of it.
These scripts reproduce the stored result files from those inputs; they do not run without the
public datasets and the recorder binaries named in the paper.

## solver/
- `gsolve.py`, `momsolve.py`, `timesolve.py`: turn one finished row into packets under the frozen
  column, row-ending and timing rules, or report that no packets fit.
- `bridge4.py`, `trig_build.py`, `typed_np.py`: build the probe and trigger flows.
- `pilot_rt.py`: the ordinary-value trigger with the values typed into rows.
- `np_build_t3.py`, `nprec_t3.py`, `rec_t3.sh`, `assemble_recorded.py`, `pilot_rt_recorded.py`,
  `recorded_control.py`: the same trigger with the flows rebuilt into packets and recorded. The first
  recorded run (recorded_results.txt, held out) was confounded because the rebuilt packets lost the
  handshake-delay columns. recorded2*.py rebuild a genuine handshake and reproduce every non-trigger
  column; recorded2_results.txt is the confirmed run (mean 0.9983 over ten seeds, clean model 0.0019).
- `share_recount.py`: counts how common the three values are in benign and attack rows.

## trigger/
Stored per-seed result files read by the figure scripts: `pilot10_results.txt` (ten seeds),
`perclass_results.txt`, `jointfreq_results.txt`, `sweep_results.txt`, `share_recount.json`.

## figures/
`fig1_fig5.py` and `fig6_fig7.py` draw the figures from `pair.json`, `reach.json` and
`defenses.json`. `tables.py` builds the LaTeX tables. `trigger_seeds.py` draws the trigger figure.
`fig_rebuilt.py` draws Figure 4 from `example.json` and `z3.json` (both encodings of z3). The name of `fig6_fig7.py` follows an earlier numbering: in the article it draws Figures 6 and 8. `trigger_seeds.py` draws Figure 7.
No value is typed into these scripts; each reads it from a file.

## PLAN.md, FREEZE_1.md5
The frozen rule language and the pre-registered test, with the checksum taken before the held-out
capture was read.

Note on `trigger_benign_share_pct`. The value 3.6 stored in the result files is the share of the
three values together over all nProbe TCP rows. On the population the detector is trained and tested
on, the share is about 12 percent of benign rows and 0 percent of attack rows, and the paper reports
those figures.
