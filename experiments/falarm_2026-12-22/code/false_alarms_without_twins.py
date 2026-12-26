import sys,glob,numpy as np
R=sys.argv[1]; S=sys.argv[2]
for tab,pre in (("unsw_one_copy.npz","nprobe"),("unsw_goflows.npz","unsw_goflows")):
    z=np.load(f"{R}/{tab}"); X=z["X"].astype(np.float32); att=z["y"]!=list(z["names"]).index("Benign"); d=z["day"]
    v=np.ascontiguousarray(X).view(np.dtype((np.void,X.shape[1]*4))).ravel(); h=np.array([hash(b.tobytes()) for b in v],np.int64)
    te=np.flatnonzero((d==2)&~att); new=~np.isin(h[te],np.unique(h[(d==1)&~att])); _,fi=np.unique(h[te],return_index=True); one=np.zeros(len(te),bool); one[fi]=True
    print(tab,"benign test",len(te),"no twin",int(new.sum()),"distinct and no twin",int((new&one).sum()))
    for f in sorted(glob.glob(f"{S}/unsw*.npz")):
        q=np.load(f)
        if len(q["test_benign"])!=len(te) or "__" not in f: continue
        b=q["test_benign"]; t=float(np.quantile(q["val_benign"],0.99,method="higher")); n=f.split("/")[-1][:-4]
        if not any(k in n for k in ("twin","none","p1","p2","typed")): continue
        print(f"{n:38s} strict t={t:.3f} all {np.mean(b>t):.4f} new {np.mean(b[new]>t):.4f} new-distinct {np.mean(b[new&one]>t):.4f} | 0.5: {np.mean(b>.5):.4f} {np.mean(b[new]>.5):.4f} {np.mean(b[new&one]>.5):.4f}")
