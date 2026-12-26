"""UNSW-NB15: join the recorded flow tables with the official attack list. Saves one table per recording folder.
A flow is an attack when addresses, ports and protocol match a listed event in either direction and the times overlap (2 s slack).
Flows that touch the attacker network but match no event are marked 'unlisted' and never used. usage: table_unsw.py RECDIR GT.csv OUT.npz"""
import sys, glob, collections, numpy as np, pandas as pd
PROTO = {"tcp": 6, "udp": 17, "icmp": 1, "ospf": 89, "sctp": 132}

def load(d, pat="*-2015_*.npz"):
    out = []
    for f in sorted(glob.glob(f"{d}/{pat}")):
        if f.endswith(".part.npz"): continue
        z = np.load(f); q = pd.DataFrame({k: z[k] for k in z.files}); q["capture"] = f.split("/")[-1][:-4]; out.append(q)
    return pd.concat(out, ignore_index=True)

def events(path):
    g = pd.read_csv(path, low_memory=False); g.columns = [c.strip() for c in g.columns]; n = len(g); ev = collections.defaultdict(list)
    num = lambda s: pd.to_numeric(s, errors="coerce").fillna(-1).astype(int).values
    cat = g["Attack category"].astype(str).str.strip().replace({"Backdoors": "Backdoor"}).values
    pr = [PROTO.get(p, -1) for p in g["Protocol"].astype(str).str.strip().str.lower()]
    for s, l, c, p, a, x, b, y in zip(num(g["Start time"]), num(g["Last time"]), cat, pr, g["Source IP"].astype(str).str.strip(), num(g["Source Port"]), g["Destination IP"].astype(str).str.strip(), num(g["Destination Port"])):
        for k in ((a, x, b, y), (b, y, a, x)): ev[k].append((s, l, p, c))
    return ev, n

def label(q, ev, slack=2):
    lab = []
    for a, x, b, y, p, t0, t1 in zip(q.IPV4_SRC_ADDR, q.L4_SRC_PORT.astype(int), q.IPV4_DST_ADDR, q.L4_DST_PORT.astype(int), q.PROTOCOL.astype(int), q.FLOW_START_MILLISECONDS / 1e3, q.FLOW_END_MILLISECONDS / 1e3):
        hit = {c for s, l, pe, c in ev.get((a, x, b, y), ()) if s - slack <= t1 and t0 <= l + slack and (pe == p or (pe == -1 and p not in (6, 17)))}
        lab.append(hit.pop() if len(hit) == 1 else "several" if hit else "unlisted" if a.startswith("175.45.176.") or b.startswith("175.45.176.") else "Benign")
    return np.array(lab)

if __name__ == "__main__":
    q = load(sys.argv[1]); ev, n = events(sys.argv[2]); q["label"] = label(q, ev); q["day"] = np.where(q.capture.str.startswith("22-1"), 1, 2)
    print("recorded flows", len(q), "listed events", n); print(pd.crosstab(q.label, q.day))
    np.savez_compressed(sys.argv[3], **{c: q[c].values.astype(str) if q[c].dtype == object else q[c].values for c in q})
