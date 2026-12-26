"""Is the rebuilt table the stored one? Prints IDENTICAL, NEAR or DIFFERENT. usage: compare_tables.py STORED.npz REBUILT.npz"""
import sys, numpy as np

def compare(a, b):
    a, b = np.load(a, allow_pickle=False), np.load(b, allow_pickle=False); ka, kb = set(a.files), set(b.files); note = []; n = len(a["y"]) if "y" in ka else 0; bad = np.zeros(n, bool); worst = 0.0; broken = False
    if ka != kb: note.append(f"only stored {sorted(ka - kb)}, only rebuilt {sorted(kb - ka)}"); broken = True
    for k in sorted(ka & kb):
        x, y = a[k], b[k]
        if x.shape != y.shape: note.append(f"{k}: shape {x.shape} against {y.shape}"); broken = True; continue
        d = (x != y) & ~((x != x) & (y != y))
        if d.any():
            rows = d.reshape(len(d), -1).any(1); broken |= k in ("y", "names", "cols", "day", "carrier", "attacker_starts", "ttl")
            if len(rows) == n: bad |= rows
            else: broken = True
            note.append(f"{k}: {int(rows.sum())} of {len(rows)} rows differ" + (f", columns {[str(c) for c in np.asarray(a['cols'])[d.any(0)]][:8]}" if d.ndim == 2 and "cols" in ka and d.shape[1] == len(a["cols"]) else ""))
    if not (ka & kb): broken = True
    worst = float(bad.mean()) if n else 0.0; note += [f"rows with any difference {int(bad.sum())} of {n}"] if bad.any() else []
    return ("DIFFERENT" if broken or worst > 0.001 else "NEAR" if note else "IDENTICAL"), len(ka & kb), note

if __name__ == "__main__": v, n, note = compare(*sys.argv[1:3]); print(sys.argv[2].rsplit("/", 1)[-1], n, "arrays compared |", "; ".join(note) or "no difference", "| WORD:", v)
