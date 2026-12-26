import re, numpy as np
rows=[]
for l in open("$HOME/uni/ALL PROJECT submission project/MASTER_SUBMISSION/C4_JISA/JISA_LaTeX_Project/tables/S7_ctu_grid_per_cell.tex"):
    m=re.match(r'^([0-9.]+) & (\d+) & ([0-9.]+) \([0-9.]+\) & ([0-9.]+)\\% & ([0-9.]+) \([0-9.]+\) & ([0-9.]+)\\% & ([0-9.]+)',l)
    if m: rows.append([float(x) for x in m.groups()])
N_TR=143046*0.8; BEN=111666; c=1.5
pred=[];obs=[];idres=[];guar_viol=0
for rate,cost,_,_,fr,ffpr,auc in rows:
    npois=round(rate*N_TR); nc=BEN-npois
    K=(1-auc)*nc/npois
    p=min(max(c-K,0),1)
    g=max(0,((1+c)-np.sqrt((c-1)**2+4*K))/2)
    ident=min(1,c-ffpr/100*nc/npois)
    idres.append(ident-fr)
    if fr+1e-9<g: guar_viol+=1
    if cost>=8: pred.append(p);obs.append(fr)
    print(f"{rate:<6}{int(cost):>3} np={npois:>5} K={K:6.2f} step={p:.3f} guar={g:.3f} obs={fr:.4f} identity={ident:.4f}")
pred,obs=np.array(pred),np.array(obs)
print("cost>=8 cells:",len(pred),"MAE",round(np.abs(pred-obs).mean(),4),"r",round(np.corrcoef(pred,obs)[0,1],4))
print("identity residual (printed FPR rounded to 0.01%): max abs",round(np.max(np.abs(idres)),4))
print("guarantee violations over 25 cells:",guar_viol)
