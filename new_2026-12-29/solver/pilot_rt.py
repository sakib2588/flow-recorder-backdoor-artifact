"""pilot_rt.py SEED : realizability-aware trigger on nProbe. Reuses the published exam's own loader, split, poison and defenses.
Trigger = client TTL 64 (constant), client window 65535 (constant), TOS 0 -- each value common in benign, all client-settable, certified realizable by auto/g4 (300/300). Prints backdoor success and which defenses catch it."""
import sys,json,pathlib,numpy as np
import train_r3 as E
SEED=int(sys.argv[1])
X,labels,sides,cols,ttl_names,min_c,max_c,trigs,arms0,pool_p,pool_t,raw_p=E.load_nprobe()
TRIG={"MIN_TTL":64.0,"MAX_TTL":64.0,"TCP_WIN_MIN_IN":65535.0,"TCP_WIN_MAX_IN":65535.0,"SRC_TOS":0.0}
ti={k:cols.index(k) for k in TRIG}
def typed(i):
    v=X[i].copy()
    for k,j in ti.items(): v[j]=TRIG[k]
    return v
arms={i:{"orig":X[i].copy(),"a":typed(i),"c":typed(i),"d":X[i].copy()} for i in pool_p+pool_t}
lin=[j for j,c in enumerate(cols) if "ttl" in c.lower() or "WIN" in c or "FLAGS" in c or "tcpWindowSize" in c]
ttl_idx,min_i,max_i=[cols.index(c) for c in ttl_names],cols.index(min_c),cols.index(max_c)
ref_idx,rem=E.split_data(sides,labels,pool_p,raw_p,SEED,False)
X_rem,ref_X=X[rem],X[ref_idx]; y_rem=np.array([labels[i]!="benign" for i in rem],np.int8)
base={k:E.fit_model(k,X_rem,y_rem,SEED) for k in ("rf","hgb")}
pool_t_atk=[i for i in pool_t if labels[i]!="benign"]
def succ(model,bmodel):
    orig=np.array([arms[i]["orig"] for i in pool_t_atk]); caught=E.pred(bmodel,orig)
    mat=np.array([arms[i]["a"] for i in pool_t_atk])
    return float((~E.pred(model,mat)[caught]).mean()) if caught.sum() else None, int(caught.sum())
poison=E.draw_poison(rem,labels,pool_p,SEED)
A,l,isp,cnt=E.apply_poison(X_rem,y_rem,rem,poison,arms,"a",ttl_idx)
pm={k:E.fit_model(k,A,l,SEED) for k in ("rf","hgb")}
out={"seed":SEED,"poisoned_rows":cnt,"train_rows":len(rem),"trigger_benign_share_pct":3.6}
for k in ("rf","hgb"):
    s,n=succ(pm[k],base[k]); bs,_=succ(base[k],base[k])
    out[f"{k}_success"]=round(s,3) if s is not None else None
    out[f"{k}_clean_baseline"]=round(bs,3) if bs is not None else None
    out["n_caught"]=n
defs={}
for dname,(ben,fl,lim) in E.compute_defenses(A,l,ref_X,lin,ttl_idx,min_i,max_i,SEED).items():
    catch=float(fl[isp[ben]].mean()); clean_removed=float(fl[~isp[ben]].mean())
    keep=np.ones(len(A),bool); keep[ben[fl]]=False
    dm={k:E.fit_model(k,A[keep],l[keep],SEED) for k in ("rf","hgb")}
    sd={}
    for k in ("rf","hgb"):
        sv,_=succ(dm[k],base[k]); sd[k]=round(sv,3) if sv is not None else None
    defs[dname]={"caught_trigger_frac":round(catch,3),"clean_rows_removed_frac":round(clean_removed,3),"success_after_defense":sd}
out["defenses"]=defs
print(json.dumps(out))
