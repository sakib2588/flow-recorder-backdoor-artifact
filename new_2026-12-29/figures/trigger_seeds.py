"""Draws the ordinary-value trigger figure from the stored per-seed results. Every dot is one seed."""
import json,pathlib,subprocess
H=pathlib.Path(__file__).resolve().parent; G=H.parent/"auto/g4"; L=lambda f:sorted((json.loads(l) for l in open(G/f)),key=lambda r:r["seed"]); P,J=L("pilot10_results.txt"),L("jointfreq_results.txt")
rows=[("clean model",[(r["hgb_clean_baseline"],None) for r in P],"gr"),("poisoned, no defense",[(r["hgb_success"],None) for r in P],"or")]
for n,R,d in(("rare value",P,"rare_single"),("TTL spread",P,"ttl_spread"),("joint frequency",J,"joint_freq_1pct_oracle"),("isolation forest",P,"isolation_forest"),("spectral signatures",P,"spectral"),("clustering",P,"severi")): rows.append((n,[(r["defenses"][d]["success_after_defense"]["hgb"],100*r["defenses"][d]["clean_rows_removed_frac"]) for r in R],"bl" if d=="severi" else "or"))
n=len(rows); a=b=""
for i,(nm,v,c) in enumerate(rows):
    y=n-1-i; off=lambda k:y+(k-(len(v)-1)/2)*0.055
    HOL="mark=o,mark size=1.4pt,%s"%c if nm in("isolation forest","spectral signatures") else "mark=*,mark size=1.5pt,%s,fill opacity=.75,draw opacity=0"%c
    a+="\\addplot[only marks,%s] coordinates {%s};\n"%(HOL,"".join("(%g,%.3f)"%(x,off(k)) for k,(x,_) in enumerate(v)))
    if v[0][1] is not None: b+="\\addplot[only marks,%s] coordinates {%s};\n"%(HOL,"".join("(%g,%.3f)"%(z,off(k)) for k,(_,z) in enumerate(v)))
ax="height=5.2cm,ymin=-.6,ymax=%g,ytick={%s},axis y line=left,axis x line=bottom,axis line style={-,black!50},tick style={black!50},xmajorgrids,grid style={black!12},tick label style={font=\\footnotesize},label style={font=\\footnotesize},title style={font=\\footnotesize\\bfseries},clip=false,extra y ticks={5.5},extra y tick labels={},extra y tick style={grid=major,grid style={black!45}}"%(n-.4,",".join(map(str,range(n))))
t=r"""\documentclass[border=2pt]{standalone}
\usepackage{mathptmx,pgfplots}\pgfplotsset{compat=1.17}\definecolor{or}{HTML}{C75B00}\definecolor{bl}{HTML}{3E78B2}\definecolor{gr}{HTML}{6B6B6B}
\begin{document}\begin{tikzpicture}
\begin{axis}[name=A,width=8.6cm,%s,yticklabels={%s},xmin=-.03,xmax=1.03,xtick={0,.25,.5,.75,1},xlabel={share of attack rows accepted},title={(a) Does the backdoor survive?}]
%s\end{axis}
\begin{axis}[at={(A.right of south east)},xshift=9mm,anchor=left of south west,width=6.4cm,%s,yticklabels={},xmin=-.6,xmax=20,xtick={0,5,10,15,20},xlabel={clean training rows removed (\%%)},title={(b) What does the defense cost?}]
%s\end{axis}\end{tikzpicture}\end{document}"""%(ax,",".join("{"+r[0]+"}" for r in reversed(rows)),a,ax,b)
(H/"trigger_seeds.tex").write_text(t); subprocess.run(["pdflatex","-interaction=nonstopmode","trigger_seeds.tex"],cwd=H,stdout=subprocess.DEVNULL)
