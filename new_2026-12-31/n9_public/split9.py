"""Same rows and same solver calls as audit9.py (frozen), only saved as they are judged.
split9.py ask : write work/ask.jsonl.  split9.py judge PART PARTS WORKERS : judge every PARTS-th row, save to work/part_*.jsonl.  split9.py table : the tables of audit9.py."""
import sys,json,time,pathlib,multiprocessing as mp
A=sys.argv[1:]; H=pathlib.Path(__file__).resolve().parent; W=H/"work"; W.mkdir(exist_ok=True); s=(H/"audit9.py").read_text(); sys.argv=["audit9.py","1000"]
line='    with mp.get_context("fork").Pool(9) as p: O=p.map(ask,[q[3] for q in Q],chunksize=32)\n'; assert s.count(line)==1; end='if __name__=="__main__": main()'; assert s.count(end)==1
new={"ask":'    (H/"work/ask.jsonl").write_text("".join(json.dumps(q)+"\\n" for q in Q)); return\n',"judge":line,"table":'    D={}; [D.update((r[0],r[1:]) for r in map(json.loads,open(f))) for f in sorted((H/"work").glob("part_*.jsonl"))]; print("judged",len(D),"of",len(Q)); assert len(D)==len(Q) and [list(q[3]) for q in Q[::97]]==[json.loads(l)[3] for l in open(H/"work/ask.jsonl")][::97]; O=[D[i] for i in range(len(Q))]\n'}[A[0]]
exec(compile(s.replace(line,new).replace(end,""),str(H/"audit9.py"),"exec"))
def job(z): i,v=z; a=ask(v); return [i,*a]
if __name__=="__main__":
    if A[0]!="judge": main()
    else:
        p0,n,w=map(int,A[1:4]); f=W/f"part_{p0}_{n}.jsonl"; done={json.loads(l)[0] for l in open(f)} if f.exists() else set()
        Z=[(i,json.loads(l)[3]) for i,l in enumerate(open(W/"ask.jsonl")) if i%n==p0 and i not in done]; t=time.time()
        with mp.get_context("fork").Pool(w) as p, open(f,"a") as o:
            for k,r in enumerate(p.imap_unordered(job,Z),1): o.write(json.dumps(r)+"\n"); o.flush(); k%500 or print(k,"of",len(Z),round(time.time()-t),"s",flush=True)
        print("part done",len(Z),round(time.time()-t),"s")
