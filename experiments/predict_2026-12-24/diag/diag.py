"""After the verdict. Which predicted fields make the nProbe cells of the last packet too large? The frozen rules are only read."""
import sys, json, collections, multiprocessing as mp
sys.path.insert(0, "rec"); sys.path.insert(0, "."); import pcapedit as pe, predict as M
C = collections.Counter
def day(d):
    P, unit = M.read(f"/data/research/c4_pc/predict_2026-12-24/data/{d}.pcap", pe); fl = M.battery_flows(f"/data/research/c4_pc/predict_2026-12-24/data/{d}.pcap", "192.168.10.", pe, P); pairs = collections.defaultdict(list)
    keys = {M.key(P[f[0]]) for f in fl}
    for p in P:
        if M.key(p) in keys: pairs[M.key(p)].append(p)
    old = {k: M.rows("nprobe", v) for k, v in pairs.items()}; out = {}
    for kind, place in [("window", "last"), ("push flag", "last"), ("window", "2")]:
        new = {}
        for f in fl:
            i = f[M.PLACES[place]]; q = M.edit_packet(P[i], kind, unit)
            if q is not None: new[i] = q
        n = C(); full = 0; norep = 0; kinds = C()
        for k in {M.key(P[i]) for i in new}:
            a = [r[:-1] for r, _ in old[k]]; b = [r[:-1] for r, _ in M.rows("nprobe", [new.get(p[M.I], p) for p in pairs[k]])]
            full += sum((C(b) - C(a)).values()); cut = lambda r: r[:8] + r[12:]; norep += sum((C(map(cut, b)) - C(map(cut, a))).values())
            if len(a) == len(b):
                for x, y in zip(a, b):
                    if x != y: n[" ".join(M.NPROBE_FIELDS[j] for j in range(len(x)) if x[j] != y[j])] += 1
        out[f"{kind}@{place}"] = {"predicted": full, "without the repeat counters": norep, "fields": dict(n)}
    return d, out
if __name__ == "__main__":
    with mp.Pool(4) as p:
        for d, o in p.imap(day, ["monday", "tuesday", "thursday", "friday"]): print(d, json.dumps(o))
