"""limits.py REC : time limits for the solver from both captures. A rule counts when both captures gave it, with 5 cuts or more and at most half as many packets against it. Safe value = 0.9 of the smaller threshold."""
import sys,json,endtime as e
rec=sys.argv[1]; L=[]
for cap in("cap_a","cap_b"):
    by={}; [by.setdefault(r["port"],[]).append(r) for r in json.load(open(f"rows_{rec}_{cap}.json"))]; ev,_,_=e.collect(json.load(open(f"{cap}.json"))["connections"],by); L.append({(r["state"],r["clock"]):r["A"] for r in e.learn_events(ev)[0] if r["n"]>=5 and r["contra"]<=r["n"]/2})
out=[]
for k in L[0]:
    m=[k]+[(k[0],c) for c in("other","side","gap") if k[1] in("other","side","gap")]; hit=[L[1][x] for x in m if x in L[1]]
    if hit: a=min(L[0][k],hit[0]); out.append([k[0],k[1],round(.9*a,3) if k[1]!="rst" else 0]); print(rec,k,"threshold",round(L[0][k],2),round(hit[0],2),"-> safe up to",out[-1][2])
    else: print(rec,k,"only in one capture, not used")
json.dump(out,open(f"limits_{rec}.json","w"))
