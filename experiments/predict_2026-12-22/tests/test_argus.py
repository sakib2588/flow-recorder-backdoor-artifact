"""Tests for argus_tables, argus_build and edit_attack_pred on small synthetic captures.
run: PYTHONDONTWRITEBYTECODE=1 <venv python> -m pytest -q -p no:cacheprovider tests"""
import json, os, pathlib, socket, struct, subprocess, sys
import numpy as np
import pytest

sys.dont_write_bytecode = True
CODE = pathlib.Path(__file__).resolve().parents[1] / "code"; sys.path.insert(0, str(CODE))
import argus_tables as at, argus_build as ab

ARGUS = pathlib.Path(at.W) / "../../results/recorded/external/argus-bin"
A, V, H = "175.45.176.1", "149.171.126.10", "59.166.0.1"


def csum(b):
    s = sum(struct.unpack(f"!{len(b) // 2}H", b)); s = (s & 0xFFFF) + (s >> 16); s = (s & 0xFFFF) + (s >> 16); return ~s & 0xFFFF


def frame(src, dst, sport, dport, flags, ttl, win, data=b""):
    a, b = socket.inet_aton(src), socket.inet_aton(dst)
    tcp = bytearray(struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 5 << 4, flags, win, 0, 0) + data)
    pad = bytes(tcp) + b"\0" * (len(tcp) % 2); struct.pack_into("!H", tcp, 16, csum(a + b + struct.pack("!BBH", 0, 6, len(tcp)) + pad))
    ip = bytearray(struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp), 1, 0, ttl, 6, 0) + a + b); struct.pack_into("!H", ip, 10, csum(bytes(ip)))
    return struct.pack("!HHH8sH", 0, 1, 6, b"\0" * 8, 0x0800) + bytes(ip) + bytes(tcp)


def capture(path):
    """Two attacker flows (four and one attacker packets), one victim-started flow whose destination is the attacker, one benign flow.
    The first flow ends on a plain ACK as the recorded attacks do: Argus does not take the window of a FIN packet."""
    pk = [(0.00, A, V, 1000, 80, 2, 63, 1000), (0.01, V, A, 80, 1000, 18, 252, 2000), (0.02, A, V, 1000, 80, 16, 63, 1000),
          (0.03, A, V, 1000, 80, 17, 63, 1000), (0.04, V, A, 80, 1000, 17, 252, 2000), (0.05, A, V, 1000, 80, 16, 63, 1000),
          (1.00, A, V, 1001, 81, 2, 63, 1000),
          (2.00, V, A, 2000, 25, 2, 252, 3000), (2.01, A, V, 25, 2000, 18, 63, 4000), (2.02, V, A, 2000, 25, 16, 252, 3000),
          (3.00, H, V, 3000, 80, 2, 31, 5000), (3.01, V, H, 80, 3000, 18, 29, 5000), (3.02, H, V, 3000, 80, 16, 31, 5000)]
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 113))
        for t, *x in pk:
            d = frame(*x); f.write(struct.pack("<IIII", 1424219000 + int(t), round(t % 1 * 1e6), len(d), len(d)) + d)
    return path


@pytest.fixture(scope="module")
def recorded(tmp_path_factory):
    d = tmp_path_factory.mktemp("rec"); versions = list(at.VERSIONS)
    for day in ("22-1-2015", "18-2-2015"): at.run(d / "tables", ARGUS, capture(d / day / "1.pcap"), versions)
    gt = d / "gt.csv"
    gt.write_text("Start time,Last time,Attack category,Protocol,Source IP,Source Port,Destination IP,Destination Port\n"
                  f"1424219000,1424219001,Exploits,tcp,{A},1000,{V},80\n1424219002,1424219003,Exploits,tcp,{V},2000,{A},25\n")
    os.environ["EDIT_VERSIONS"] = ",".join(versions); os.environ["EXPECT"] = "2"
    ab.main(d / "tables", gt, d / "out")
    del os.environ["EDIT_VERSIONS"], os.environ["EXPECT"]
    return d


def test_last_packet_only(tmp_path):
    c = capture(tmp_path / "c.pcap"); flows = at.choose(c); before = c.read_bytes()
    assert [len(f) for f in flows] == [4, 1]
    n, undo = at.apply_version(c, flows, *at.VERSIONS["tL"])
    ttl = lambda b, ip: b[ip + 8]
    assert n == 2 and ttl(c.read_bytes(), flows[0][-1][0]) != ttl(before, flows[0][-1][0])
    assert ttl(c.read_bytes(), flows[0][0][0]) == ttl(before, flows[0][0][0])


@pytest.mark.parametrize("v", list(at.VERSIONS))
def test_restoration(tmp_path, v):
    c = capture(tmp_path / "c.pcap"); h = at.sha(c); n, undo = at.apply_version(c, at.choose(c), *at.VERSIONS[v])
    assert n and at.sha(c) != h
    at.restore(c, undo); assert at.sha(c) == h


def test_second_skips_one_packet_flows(tmp_path):
    flows = at.choose(capture(tmp_path / "c.pcap")); assert len(at.targets(flows, 1)) == 1


def test_row_order_mismatch(recorded):
    rows = at.read(recorded / "tables/plain/22-1-2015_1.pcap.csv.gz")
    with pytest.raises(AssertionError): at.check_rows(rows, rows[::-1], "x")
    with pytest.raises(AssertionError): at.check_rows(rows, rows[1:], "x")


def test_columns_day_carrier_labels(recorded):
    z = np.load(recorded / "out/edits_argus20.npz"); w = np.load(recorded / "out/edits_argus40.npz"); cols = list(z["cols"])
    diff = lambda v: {cols[j] for j in range(len(cols)) if (z[f"E_{v}"][:, j] != z["X"][:, j]).any()}
    assert diff("tL") == {"sTTL"} and diff("wL") == {"sWIN"}                                # swapped version folders would show here
    assert set(z["day"].tolist()) == {1, 2} and (z["day"] == 1).sum() == (z["day"] == 2).sum()
    src_is_victim = ~z["carrier"]; assert z["carrier"].sum() == 2 and src_is_victim.sum() == 4; assert (z["X"][z["carrier"], cols.index("sTTL")] == 63).all()  # attacker as destination is not a carrier
    assert len(set(z["y"].tolist())) == 2
    assert np.array_equal(w["X"][:, :len(cols)], z["X"]) and list(w["cols"])[:len(cols)] == cols


def small_table(path, seed):
    r = np.random.default_rng(seed); n = 600; X = r.integers(0, 50, (n, 4)).astype(np.float32)
    y = (X[:, 1] > 25).astype(np.int16); E = X.copy(); E[:, 0] += 1
    np.savez(path, X=X, E_tL=E, y=y, names=np.array(["Benign", "Exploits"]), cols=np.array(["sTTL", "dur", "sWIN", "spkts"]),
             day=np.where(np.arange(n) < 400, 1, 2).astype(np.int8), time=np.arange(n) * 1000.0, carrier=r.random(n) < 0.7)


def same(rs):
    """Records without the config and time, at rate 0 and 0.01. Rounded: the threaded forest sums scores in a varying order (last bit)."""
    round_ = lambda v: {k: round_(x) for k, x in v.items()} if isinstance(v, dict) else round(v, 9) if isinstance(v, float) else v
    return {(r["poison"], r["rate"], r["rule"]): round_({k: v for k, v in r.items() if k not in ("config", "seconds")}) for r in rs if r["rate"] != "all"}


def run(script, data, out, **env):
    subprocess.run([sys.executable, "-B", str(script), str(data), str(out), "5", "rf"], check=True, capture_output=True,
                   env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1", ARGUS_W=at.W, **env))
    return [json.loads(x) for x in open(out)]


def test_same_numbers_and_resume_key(tmp_path):
    data = tmp_path / "t.npz"; small_table(data, 1)
    old = run(pathlib.Path(at.W) / "edit_attack.py", data, tmp_path / "old.jsonl")
    new = run(CODE / "edit_attack_pred.py", data, tmp_path / "new.jsonl")
    assert same(old) == same(new)
    assert len(run(CODE / "edit_attack_pred.py", data, tmp_path / "new.jsonl")) == len(new)          # same table: nothing added
    small_table(data, 2)
    assert len(run(CODE / "edit_attack_pred.py", data, tmp_path / "new.jsonl")) == 2 * len(new)      # same shape, other content
    assert len(run(CODE / "edit_attack_pred.py", data, tmp_path / "new.jsonl", MAX_FEATURES="4")) == 3 * len(new)


def test_pad(tmp_path):
    import edit_attack_pred as ep
    data = tmp_path / "t.npz"; small_table(data, 1); z = np.load(data); X = z["X"]; E = {"tL": z["E_tL"]}
    day = z["day"]; wide, source = ep.pad(X, E, 5, day)
    assert wide.shape == (len(X), 9) and wide.dtype == np.float32 and 0 not in source          # column 0 is the edited one
    assert np.array_equal(wide[:, 4:], E["tL"][:, 4:]) and np.array_equal(wide[:, :4], X)
    for i, j in enumerate(source): assert all(np.array_equal(np.sort(wide[day == d, 4 + i]), np.sort(X[day == d, j])) for d in (1, 2)) and not np.array_equal(wide[:, 4 + i], X[:, j])
    old = run(pathlib.Path(at.W) / "edit_attack.py", data, tmp_path / "old.jsonl")
    new = run(CODE / "edit_attack_pred.py", data, tmp_path / "new.jsonl", PAD="0")
    assert same(old) == same(new)
    padded = run(CODE / "edit_attack_pred.py", data, tmp_path / "new.jsonl", PAD="5")
    assert len(padded) == 2 * len(new) and "|pad 5|" in padded[-1]["config"]


def test_number():
    assert [ab.number(v) for v in ("", "3.5", "0x0303", "-nan")] == [0.0, 3.5, 771.0, 0.0]
    with pytest.raises(AssertionError): ab.number("inf")
