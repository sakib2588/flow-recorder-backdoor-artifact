"""zone.py REC : safe values of each clock = below the smallest value at which the recorder ever cut; sure values = above the largest value at which it did not cut."""
import sys,json,endtime as e
rec=sys.argv[1]; EV=[]
for cap in("cap_a","cap_b"):
    by={}; [by.setdefault(r["port"],[]).append(r) for r in json.load(open(f"rows_{rec}_{cap}.json"))]; ev,_,amb=e.collect(json.load(open(f"{cap}.json"))["connections"],by); EV+=ev; print(cap,"left out",amb)
val=lambda x,c:x["clock"][c]
def show(name,X,c,edges):
    cut=sorted(val(x,c) for x in X if x["cut"]); no=sorted(val(x,c) for x in X if not x["cut"]); print(name,"| cuts",len(cut),"smallest",[round(v,2) for v in cut[:6]],"| not cut",len(no),"largest",[round(v,2) for v in no[-4:]])
    print("    clock: cut / not cut ",*[f"{a}-{b}: {sum(a<=v<b for v in cut)}/{sum(a<=v<b for v in no)}" for a,b in zip(edges,edges[1:])],sep="  ")
nf=[x for x in EV if val(x,"fin1") is None and val(x,"rst") is None]; T=(300,1800) if rec=="goflows" else (60,120)
show("total time, no FIN, no RST, short gap",[x for x in nf if val(x,"row") is not None and val(x,"gap")<T[0]*.5],"row",[0,T[1]*.5]+[T[1]*k for k in(.9,.95,.96,.97,.98,.99,1,1.01,1.05,2)])
show("silence, no FIN, no RST, short total",[x for x in nf if val(x,"row") is not None and val(x,"row")<T[1]*.9],"gap",[0]+[T[0]*k for k in(.5,.8,.9,.95,1,1.02,1.05,1.1,2)])
bf=[x for x in EV if x["state"]["bothFIN"] and val(x,"row") is not None and val(x,"row")<T[1]*.9]
for c in("gap","fin1","fin2"): show("both FIN, clock "+c,bf,c,[0,.5,2,5,8,9,10,10.5,11,12,15,20,60])
of=[x for x in EV if x["state"]["anyFIN"] and not x["state"]["bothFIN"] and val(x,"row") is not None and val(x,"row")<T[1]*.9]
for c in("gap","fin1"): show("one FIN, clock "+c,of,c,[0,1,5,9,10,11,15,30,50,60,62,70])
show("after RST",[x for x in EV if val(x,"rst") is not None and val(x,"row")<T[1]*.9],"rst",[0,1,5,10,11,15,30,60,62,100])
