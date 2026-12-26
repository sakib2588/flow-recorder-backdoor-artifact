import sys,numpy as np
for f in sys.argv[1:]:
    z=np.load(f); X=z["X"].astype(np.float32); y=z["y"]!=list(z["names"]).index("Benign"); d=z["day"]
    v=np.ascontiguousarray(X).view(np.dtype((np.void,X.shape[1]*4))).ravel(); h=np.array([hash(b.tobytes()) for b in v],np.int64)
    if len(set(d.tolist()))<2: print(f,"one day only"); continue
    tr=d==1; te=d==2; B=np.unique(h[tr&~y]); A=np.unique(h[tr&y])
    print(f[-30:],"cols",X.shape[1],"| benign test",int((te&~y).sum()),"twin in benign train",round(float(np.isin(h[te&~y],B).mean()),4),"in attack train",round(float(np.isin(h[te&~y],A).mean()),5),"| attack test",int((te&y).sum()),"twin in attack train",round(float(np.isin(h[te&y],A).mean()),4),"in benign train",round(float(np.isin(h[te&y],B).mean()),5),flush=True)
