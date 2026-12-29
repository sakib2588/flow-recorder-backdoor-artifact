import pathlib,re
T=pathlib.Path("tables")
Y,NO=r"\yes",r"\no"
(T/"tab_poison.tex").write_text(r"""\begin{table}[tbp]
\centering
\footnotesize
\setlength{\tabcolsep}{4.5pt}
\renewcommand{\arraystretch}{1.12}
\caption{How the trigger enters training and test.}
\label{tab:poison}
\begin{tabular}{@{}>{\raggedright\arraybackslash}p{0.47\linewidth}cccc@{}}
\toprule
 & \multicolumn{2}{c}{Poison rows} & \multicolumn{2}{c}{Test attacks} \\
\cmidrule(lr){2-3}\cmidrule(l){4-5}
Comparison & typed & edited & typed & edited \\
\midrule
Typed against edited trigger, and its repeat & \yes & \no & \yes & \yes \\
TTL trigger of H{\o}yheim et al., doubled captures & \yes & \yes & \yes & \yes \\
Recorders, alarm thresholds, dose, defenses & \no & \yes & \no & \yes \\
\bottomrule
\end{tabular}
\tabnote{Typed means written into the finished table, and edited means changed in a packet and then recorded. In the last row the test repeats the edit used for the poison. The test of the flag and the latency fields trains on the full recorded edit and writes only parts of it into the test rows.}
\end{table}
""")
t=(T/"tab_terms.tex").read_text()
t=t.replace(r"\begin{table}[tbp]",r"\begin{table*}[t]").replace(r"\end{table}",r"\end{table*}")
E=dict(re.findall(r"^([A-Z][^&\n]*?) & (.*?) \\\\$",t,re.M)); E.pop("Term",None); assert len(E)==18,len(E)
G=[("Trigger and data",["Typed trigger","Edited trigger","Gap","Poison","Doubled captures"]),("Models and scores",["Clean model","Label-noise model","Accepted share","Added acceptance","Strict threshold","Health gate","Backdoor present","Backdoor absent"]),("Reach of an edit",["Reach of an edit","Reaches, does not reach","Reach table","Reached field","Reach-pruning"])]
left=[("h",G[0][0])]+G[0][1]+[("h",G[2][0])]+G[2][1]; right=[("h",G[1][0])]+G[1][1]
assert sorted(sum((g for _,g in G),[]))==sorted(E),set(E)^set(sum((g for _,g in G),[]))
def col(L): return r"\begin{tabular}[t]{@{}>{\raggedright\arraybackslash}p{0.24\linewidth}>{\raggedright\arraybackslash}p{0.71\linewidth}@{}}"+"\n\\toprule\n"+"".join((("\\midrule\n" if i else "")+r"\multicolumn{2}{@{}l}{\textbf{"+x[1]+"}} \\\\\n") if isinstance(x,tuple) else f"{x} & {E[x]} \\\\\n" for i,x in enumerate(L))+"\\bottomrule\n\\end{tabular}"
(T/"tab_terms.tex").write_text(r"""\begin{table*}[t]
\centering
\footnotesize
\setlength{\tabcolsep}{4pt}
\renewcommand{\arraystretch}{1.08}
\caption{Terms used in the results.}
\label{tab:terms}
\begin{minipage}[t]{0.485\linewidth}
"""+col(left)+"\n\\end{minipage}\\hfill\n\\begin{minipage}[t]{0.485\\linewidth}\n"+col(right)+"\n\\end{minipage}\n\\end{table*}\n")
# scope
R=[("Rebuilding rows",[("Frozen rules rebuild unseen real rows","C","nProbe, go-flows","no model","learned columns, one-row connections of up to 200 packets")]),
("Triggers",[("Three ordinary values make a backdoor","C","nProbe","0.5","typed rows, gradient boosting, clustering stops it on nine of ten seeds"),
("A typed trigger passes more often than the edited first packet","UCG","nProbe 44","strict, 0.5","near complete at 0.5 only. CIC at strict in DoS classes only, not visible at 0.1 percent false alarms"),
("A TTL change on packet 1 works","UC","go-flows","all six","--"),
("The same change adds nothing","UC","nProbe 44","all six","packet 1 captured once, UNSW gate fails at 0.5, adds 0.11 on GeNIS"),
("A TTL change on packet 2 works","UC","nProbe 44","0.05 to 0.5","weaker at strict"),
("A window or CWR edit works","U","nProbe 73","all six","window edit not trained on CIC"),
("A CWR edit works","C","nProbe 73","strict to 0.3","on the flows that carry it, gate fails on one seed at 0.5"),
("A model without flag fields still learns the CWR edit","U","nProbe 73","strict, 0.5","below our criterion of 0.85 at strict")]),
("Reading rules",[("Rules predict from packets which edits arrive","C","four recorders","no model","inside clients on four days, mainly nProbe and Argus"),
("Rules written from source code predict the same","CG","YAF, Tstat, nfpcapd","no model","eight captures, TCP flows"),
("Rules give outcomes on internet traffic","M","six besides nfpcapd","no model","no labels, nfpcapd fails, one Argus edit wrong, counts below criterion")]),
("Removing reached fields",[("Stops the measured edits","U","nProbe 73","strict to 0.3","recall is lost at 0.5"),("The same, main split","C","nProbe 73","strict","recall is lost above it"),("The same, second split","C","nProbe 73","strict, 0.1, 0.5","other thresholds not tested"),("Two larger edits pass the removal","U","nProbe 73","strict, 0.1","other thresholds not tested")])]
b=""
for i,(g,rows) in enumerate(R):
    b+=("\\midrule\n" if i else "")+r"\multicolumn{8}{@{}l}{\textbf{"+g+"}} \\\\\n"+"".join(f"{c} & "+" & ".join(Y if k in d else "" for k in "UCGM")+f" & {r} & {h} & {l} \\\\\n" for c,d,r,h,l in rows)
(T/"tab_scope.tex").write_text(r"""\begin{table*}[t]
\centering
\footnotesize
\setlength{\tabcolsep}{4pt}
\renewcommand{\arraystretch}{1.06}
\caption{Where each main claim was tested.}
\label{tab:scope}
\begin{tabular}{@{}>{\raggedright\arraybackslash}p{0.275\linewidth}cccc>{\raggedright\arraybackslash}p{0.125\linewidth}>{\raggedright\arraybackslash}p{0.095\linewidth}>{\raggedright\arraybackslash}p{0.265\linewidth}@{}}
\toprule
Claim & UNSW & CIC & GeNIS & MAWI & Recorder & Holds at & Limit \\
\midrule
"""+b+r"""\bottomrule
\end{tabular}
\tabnote{All models here are random forests, except for the three ordinary values. UNSW stands for UNSW-NB15, CIC for CIC-IDS-2017 and MAWI for the internet recording. Strict stands for the strict threshold, and all six are the alarm thresholds of Section S15 of the supplementary material. The typed and edited gap also holds without a threshold on UNSW-NB15 and CIC-IDS-2017.}
\end{table*}
""")
# recorders: color, separated blocks, legend at table width
p=T/"tab_recorders.tex"; t=p.read_text()
a=t.index(r"\begin{tabular}"); e=t.index(r"\end{tabular}"); g=t[a:e]
g=re.sub(r"\\begin\{tabular\}\{.*?\}\n",lambda m:r"\begin{tabular}{@{}lcccccc@{\hspace{16pt}}cccc@{}}"+"\n",g,count=1)
t=t[:a]+g+t[e:]; t=t.replace("gray!45","bdstrong").replace("gray!18","bdweak").replace(r"r{8pt}","r{16pt}")
s=t.index(r"\par\vspace{3pt}{\scriptsize"); z=t.index("\n",s)
t=t[:s]+r"\par\vspace{4pt}{\footnotesize\colorbox{bdstrong}{\strut$1.00$} backdoor\quad\colorbox{bdweak}{\strut$0.43$} weaker effect\quad\textcolor{black!50}{$0.37$} as labels only\quad$^{*}$ gate fails\quad -- no TTL field\quad\emph{n.t.} not trained}"+t[z:]
p.write_text(t)
m=pathlib.Path("main.tex"); x=m.read_text()
if "bdstrong" not in x: m.write_text(x.replace(r"\usepackage{pifont}","\\usepackage{pifont}\n\\AtBeginDocument{\\definecolor{bdstrong}{HTML}{E9A66B}\\definecolor{bdweak}{HTML}{F8E3D0}}",1))
