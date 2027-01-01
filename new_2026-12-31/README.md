# Tests of December 29, 2026, to January 1, 2027

Programs, plans, checksums and result files behind Sections 3.2 and 4.1 of the article, and behind Section S57 of the supplement.
Captures, recorder binaries, files of dataset rows and files over 5 MB are not here. `python3 check_paper_numbers.py` recomputes
the main numbers of these sections from the stored files, without captures or recorders.

| Folder | Content |
|---|---|
| `auto` | The learner (`r3/infer.py`, `r3/cut.py`), its probes, the learned rules of go-flows and nProbe, time limits, the solver, and the checksums of the frozen files |
| `n1_frozen` | First test of the frozen programs |
| `n2_ipfixprobe` | A third recorder |
| `n3_novelty` | Rebuilt rows compared in every exported column, and the published packet edit |
| `n4_novelty` | go-flows, all 48 learned columns |
| `n5_novelty`, `n6_novelty` | Six further nProbe columns, handled by hand |
| `n7_fresh` | Main test: 3,000 rows for each recorder from a network not read before |
| `n8_exact` | Every packet list of five small families |
| `n8b_attack` | A separate search for packets behind rows called impossible |
| `n8c_window` | Window deviation in small steps |
| `n8d_hard` | nProbe rows that pass simple checks. `names_real.py` gives a figure that was withdrawn as a headline, see RESULT_N8D.md |
| `n9_public` | Four public tables without packets |
| `n10_smt` | The general solver z3 on the same rows |
| `n11_rounding` | Rounded cells |
| `n12_checks` | Hand-written checks against the solver |
| `n13_third` | **Failed test.** The frozen programs on tcptrace, a recorder they had not seen: 20 of 59 varying columns learned, 357 of 3,000 rows written again. tcptrace itself is not included |
| `n13_handshake` | Rows written by packets that open with a TCP handshake |
| `n14_smt` | A second, fairer comparison with z3: every learned rule is given to it, and nProbe is included. The job lists hold rows of the CTU-Normal captures and are not included; `prep14.py` makes them |
| `n15_informed` | A hand checker that knows the column names and one public report on the TTL columns. The saved pages of the guide and the issue tracker are not included |
| `n22_counts` | The same go-flows rows with a second z3 encoding, which builds 145 of the 150 real rows, where the one of `n14_smt` builds 75. Our solver is therefore not needed there. `solve22.py` and `count22.py` need the job list of `n14_smt` |
| `n25_easy` | How easily single fields separate the attacks in our nProbe tables (Section S57). `make_s57.py` writes the section from the `real_*.json` files. `recount.py` needs the nProbe tables, which are not included. The first version of this check, which the plan names, is not included either; `leadctl` in the result files marks the control of that first version |

Local paths, and remarks about who asked for or checked a test, were replaced or removed in the files named in `EDITED_FILES.sha256`; the sum there is that of the file before the edit. These files no longer match the checksums in the `MD5` files of their test.
Scripts call each other through this folder layout. Those that record need the recorder named in the article.

## Two things to know
- The learned nProbe rules and time limits belong to nProbe 11.2.261008 with the settings of our recording scripts. Another build or other settings need new probes.
- Known fault of the solver: it can return packets that pass the recorder's idle timeout, so that the recorder splits them into several rows. In one go-flows test this was 53 of 4,299 built answers. Count a built answer only after the recorder has replayed it.
