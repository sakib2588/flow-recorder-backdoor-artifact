"""Is every packet in these captures recorded twice, with a TTL one lower the second time? Compares everything else in the packet byte by byte.
usage: twice_captured.py CAPTURE..."""
import sys, mmap, struct, collections
sys.path.insert(0, __file__.rsplit("/", 1)[0]); import pcapedit as pe

def check(path, limit=400_000, window=1.0):
    last, n, pair, dt, gaps, types = {}, 0, 0, [], collections.Counter(), collections.Counter(); single = collections.Counter()
    m, _, _, _, _, link = next(pe.frames(path))
    for p in pe.packets(path):
        n += 1
        if n > limit: break
        L = min(m[p.ip + 2] << 8 | m[p.ip + 3], 1500); b = m[p.ip:p.ip + L]; k = hash(b[:8] + b[9:10] + b[12:])        # all but TTL and header checksum
        q = last.pop(k, None)
        if q and p.t - q[0] <= window: pair += 1; gaps[q[1] - p.ttl] += 1; dt.append(p.t - q[0])
        else: last[k] = (p.t, p.ttl); 
        if link == 113: types[m[p.ip - 16] << 8 | m[p.ip - 15]] += 1
    dt.sort(); n = min(n, limit)
    return f"{'/'.join(path.split('/')[-2:]):34s} link {link:3d} packets {n} in identical pairs {2 * pair / n:.4f} TTL drop {gaps.most_common(3)} delay ms {round(dt[len(dt) // 2] * 1e3, 3) if dt else None} codes {dict(types)}"

def safe(c):
    try: return check(c)
    except Exception as e: return f"{c}: {type(e).__name__} {e}"

if __name__ == "__main__":
    from multiprocessing import Pool
    with Pool(6) as pool:
        for x in pool.imap(safe, sys.argv[1:]): print(x, flush=True)
