"""Writes the S57 draft from real_*.json. Run in this folder."""
import json, sys
L = {"unsw": "UNSW-NB15", "cic": "CIC-IDS-2017", "genis": "GeNIS"}; tt = lambda s: r"\texttt{" + s.replace("_", r"\_") + "}"; rows = []; n = 0
for d in L:
    j = json.load(open(f"real_{d}.json")); rows.append(r"\multicolumn{6}{@{}l}{\emph{" + L[d] + r"}} \\")
    for c, r in j.items():
        o = r["best_other_fields"][0]; n += 1
        rows.append(f"{c} & {r['seeds']} & {r['ttl']:.3f} & {r['win']:.3f} & {tt(o[0])} & {o[1]:.3f} \\\\")
body = r"""\section{How easy the attacks are in our tables}
\label{sec:s-easy}
Section 5 of the paper says that attacks are easy to tell from normal traffic in our nProbe tables. This section gives the check behind it.

\paragraph{Setup} We took the TCP rows with at least two client packets from the nProbe tables of the three datasets. Ten-minute blocks of the capture went at random to training or test, with five seeds. We judged a class if at least three seeds left 200 or more attack rows on both sides, with at most 10,000 attack rows and 30,000 normal rows per side. Sixteen classes passed this rule. The score is the balanced accuracy, the mean of the shares of attack and normal rows that are classified correctly, so 0.5 is guessing. One decision tree of depth six saw only the TTL fields and another only the TCP window fields. Every other field was then given to a tree of its own.

\paragraph{Controls} The plan, the controls and the pass levels were fixed before we scored the real labels, but we already knew the scores of a first version of this check. When the labels were permuted over training and test rows together, the mean score of every class was between 0.495 and 0.502. A planted column that equals the label with 20 percent of its values flipped scored 0.791 to 0.820, where 0.80 is expected. A planted number whose best possible score is 0.90 scored 0.893 to 0.906.

\paragraph{Result} Table~\ref{tab:s-easy} gives the medians. We had asked for at least 0.97 from the better of the two trees in every class, and this failed. The lowest class is DoS Slowhttptest with 0.921, then Bot with 0.953. The other 14 reach at least 0.99. The TTL and the window are not special, because in 15 of the 16 classes another single field also reaches 0.97. The best other field was picked by its test score among all other fields, so its value is slightly flattering. In GeNIS the TTL says almost nothing and the window does the work.

The same hosts and tools stand on both sides of every split. The scores therefore describe these tables and not how a detector does on new attackers.

\begin{table}[htbp]
\centering
\footnotesize
\caption{Balanced accuracy of small trees on few fields.}
\label{tab:s-easy}
\setlength{\tabcolsep}{4.5pt}
\begin{tabular}{@{}lrrrlr@{}}
\toprule
Attack class & Seeds & TTL fields & Window fields & Best other field & Score \\
\midrule
""" + "\n".join(rows) + r"""
\bottomrule
\end{tabular}
\tabnote{Medians over the seeds that left enough rows, whose number is in the second column. Field names are those of nProbe. When several other fields tie, the table names one of them.}
\end{table}
"""
assert n == 16; open(sys.argv[1], "w").write(body)
