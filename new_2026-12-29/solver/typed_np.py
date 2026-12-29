"""typed_np.py : nProbe training rows, automatic answers beside the hand-written solver's (np_arms.json, verdict_a): arms orig, a (typed), c (repaired by hand-written code)"""
import sys,json,collections,multiprocessing as mp,hashlib
sys.argv=["bridge4.py","nprobe","0","x"]; import bridge4 as b, gsolve
def one(z):
    i,t,arm,hand,row=z; r={c:row[c] for c in b.rules if c in row}; a=gsolve.solve(r and {c:b.rules[c] for c in r},b.BL,b.E2,r,max_packets=200,max_steps=20000,ranges=b.RG,limits=b.LIM); return t,arm,hand,a["status"],a["columns"] or a["reason"],i
if __name__=="__main__":
    Z=[]; big=0
    for o in json.load(open(b.Q.parents[1]/"repair3/np_arms.json")):
        if o["orig"]["IN_PKTS"]+o["orig"]["OUT_PKTS"]>200: big+=1; continue
        for arm in("orig","a","c"):
            if o[arm]: Z.append((o["id"],o["trigger"],arm,o["verdict_a"] if arm=="a" else "real or repaired",o[arm]))
    with mp.get_context("fork").Pool(5) as p: O=p.map(one,Z,chunksize=20)
    print("rows",len(Z),"| connections over 200 packets left out",big)
    for k,n in sorted(collections.Counter(o[:4] for o in O).items()): print("  ",*k,n)
    print("contradictions named:"); [print("  ",n,k) for k,n in collections.Counter((o[0],o[1],str(o[4])) for o in O if o[3]!="BUILT").most_common(8)]; json.dump(O,open("typed_np.json","w"))
