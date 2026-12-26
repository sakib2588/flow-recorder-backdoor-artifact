import mmap, os, pathlib, shutil, struct, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "code")); import edit_big as B
pe = B.pe; P = pathlib.Path(os.environ["C4_ROOT"]) / "results/recorded/battery/plain.pcap"


def ips():
    s = {}
    for p, f, _ in pe.walk(P):
        if f.proto == 6 and f.src.startswith("175.45.176.") and p.src == f.src and p.sport == f.sport: s.setdefault(id(f), (f, []))[1].append((p.t, p.ip))
    return [sorted(v[1])[1][1] for v in s.values() if len(v[1]) > 1]


def summed(m, i): x = sum(struct.unpack_from("!10H", m, i)); x = (x & 65535) + (x >> 16); return (x & 65535) + (x >> 16)


def test_ttl(tmp_path):
    c = tmp_path / "a.pcap"; shutil.copyfile(P, c); I = ips(); assert len(I) > 1000
    with open(c, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
        for i in I: B.battery.apply(m, "ttl 100", i, None, True)
        assert all(m[i + 8] == 100 and summed(m, i) == 65535 for i in I)
    a, b = P.read_bytes(), c.read_bytes(); assert len(a) == len(b); d = {k for k in range(len(a)) if a[k] != b[k]}
    ok = {i + o for i in I for o in (8, 10, 11)}; assert d <= ok


def test_copy(tmp_path):
    c = tmp_path / "a.pcap"; shutil.copyfile(P, c); I = ips(); n = B.insert_copies(c, I); assert n == len(I)
    A, D = [(p.src, p.dst, p.sport, p.dport, p.size, p.ttl) for p in pe.packets(P)], [(p.src, p.dst, p.sport, p.dport, p.size, p.ttl) for p in pe.packets(c)]
    assert len(D) == len(A) + n
    j = 0; extra = 0
    for x in D:
        if j < len(A) and x == A[j]: j += 1
        else: extra += 1
    assert j == len(A) and extra == n
