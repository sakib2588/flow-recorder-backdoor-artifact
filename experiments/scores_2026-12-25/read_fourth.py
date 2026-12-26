"""The fourth table, read after the cause of its guard miss was known (GUARD_CAUSE.md). Same auc() and same line of 0.05 as judge_scores.py."""
import numpy as np
from judge_scores import auc, at_budget, SEEDS, V
gap=[]
for s in SEEDS:
    S={k:np.load(f"out/unsw_goflows_{s}_{k}.npz") for k in ("twin","none","typed")}; A={k:{v:round(auc(S[k][v],S[k]["benign"]),4) for v in V} for k in S}; gap.append(auc(S["typed"]["p1"],S["typed"]["benign"])-auc(S["typed"]["typed"],S["typed"]["benign"]))
    print(s,"gap",round(gap[-1],5),A); z=S["typed"]; print("   budgets plain/typed/p1",{q:[round(float((z[v]<=at_budget(z["benign"],q)).mean()),4) for v in V] for q in (1e-4,1e-3,1e-2,5e-2)})
print("WORD:", "BEHAVES AS SAID" if max(map(abs,gap))<=0.05 else "DOES NOT BEHAVE AS SAID")
