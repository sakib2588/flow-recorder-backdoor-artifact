import sys, numpy as np
sys.path.insert(0, 'novelty/recorded_r11')
import predict as pr
def load_raw(path):
    z=np.load(path); cols=[str(c) for c in z['cols']]; X=z['X']; att=z['y']!=list(z['names']).index('Benign')
    tr=np.flatnonzero(z['day']==1); fit=tr[np.argsort(z['time'][tr],kind='stable')][:int(.8*len(tr))]
    if 'carrier' in z.files: can=z['carrier']
    else:
        c='apply(packetTotalCount,forward)' if 'ttl' in z.files else 'IN_PKTS'; can=(z['attacker_starts'] if 'attacker_starts' in z.files else np.ones(len(X),bool))&(X[:,cols.index(c)]>=2)
    return z,cols,X,att,fit,can
def u_of(path, edit):
    z,cols,X,att,fit,can=load_raw(path); Z=pr.scale(X,cols)
    A=Z[fit[att[fit]]]; B=Z[fit[~att[fit]]]; src=fit[att[fit]&can[fit]]
    key='E_'+edit
    if key not in z.files: return None
    E=pr.scale(z[key][src],cols); x=Z[src]; ch=(E!=x)
    chg=np.flatnonzero(ch.any(0)); out={}
    for j in chg:
        k=ch[:,j]; vals=E[k,j]; v=np.median(vals)
        hi=(np.mean(A[:,j]>=v)==0)*( (B[:,j]>=v).sum()*0 + (E[k,j]>=v).sum() )/max(((E[k,j]>=v).sum()+(B[:,j]>=v).sum()),1)
        lo=(np.mean(A[:,j]<=v)==0)*( (E[k,j]<=v).sum() )/max(((E[k,j]<=v).sum()+(B[:,j]<=v).sum()),1)
        r=float(k.sum()/ch.any(1).sum()); out[cols[j]]=(r,float(max(hi,lo)))
    um=sum(r*u for r,u in out.values()); return um, out
for path,e in [('results/recorded/confirm/dual/edits_goflows.npz','c1'),
               ('results/recorded/confirm/dual/edits_goflows.npz','t1'),
               ('results/recorded/confirm/dual/edits_goflows.npz','w1'),
               ('results/recorded/confirm/wide/edits_nprobe.npz','c2'),
               ('results/recorded/confirm/nfstream/edits_nfstream.npz','c2')]:
    try:
        r=u_of(path,e)
        if r is None: print(path.split('recorded/')[1], e, 'edit not in table'); continue
        um,out=r; top=sorted(out.items(),key=lambda kv:-kv[1][0])[:3]
        print(f"{path.split('recorded/')[1]:40s} {e}  u_weighted {um:.3f}  top:", [(k,round(a,2),round(b,2)) for k,(a,b) in top])
    except Exception as ex: print(path, e, 'ERR', type(ex).__name__, str(ex)[:120])
