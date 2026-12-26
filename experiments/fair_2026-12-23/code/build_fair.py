"""the CIC table with a new day column (1 train, 2 test) and a validation mark. usage: build_fair.py SRC OUT"""
import sys, numpy as np


def assign(t, y, benign, k):
    """per flow: 1 fit, 3 validation, 2 test"""
    u, inv = np.unique((t // 300000).astype(np.int64), return_inverse=True); C = np.zeros((len(u), k), int); np.add.at(C, (inv, y), 1); C[:, benign] = 0
    lead = np.where(C.sum(1) > 0, C.argmax(1), benign); part = np.zeros(len(u), int)
    for g in range(k):
        b = np.flatnonzero(lead == g); part[b[1::2]] = 2; tr = b[0::2]; part[tr] = 1; part[tr[4::5]] = 3
    return part[inv]


if __name__ == "__main__":
    z = np.load(sys.argv[1]); y = z["y"].astype(int); names = [str(n) for n in z["names"]]; p = assign(z["time"], y, names.index("Benign"), len(names)); assert set(p) == {1, 2, 3}
    D = {k: z[k] for k in z.files}; D["day"] = np.where(p == 2, 2, 1).astype(z["day"].dtype); D["valid"] = p == 3; np.savez(sys.argv[2], **D)
    for i, n in enumerate(names): print(f"{n[:26]:26s} fit {int(((y == i) & (p == 1)).sum()):7d} validation {int(((y == i) & (p == 3)).sum()):6d} test {int(((y == i) & (p == 2)).sum()):7d}")
    assert int(((y == names.index("PortScan")) & (p == 1)).sum()) >= 10000, "NO VERDICT, too few PortScan flows"
