"""Load a labeled recording in little memory: float32 inputs, one small code for the label. Shared by the sheet and the experiments."""
import numpy as np
NOT_INPUT = set("IPV4_SRC_ADDR IPV4_DST_ADDR L4_SRC_PORT L4_DST_PORT L7_PROTO SRC_TO_DST_SECOND_BYTES DST_TO_SRC_SECOND_BYTES FLOW_START_MILLISECONDS FLOW_END_MILLISECONDS DNS_QUERY_ID capture label day".split())

def load(path):
    """Returns X (rows by inputs), input names, label codes, label names, day. 'several' and 'unlisted' flows are left out."""
    z = np.load(path); names, y = np.unique(z["label"], return_inverse=True); keep = ~np.isin(names, ["several", "unlisted"])[y]
    cols = [c for c in z.files if c not in NOT_INPUT]; X = np.empty((int(keep.sum()), len(cols)), np.float32)
    for j, c in enumerate(cols): X[:, j] = z[c][keep]
    return X, cols, y[keep].astype(np.int16), [str(n) for n in names], z["day"][keep].astype(np.int8)

def row_hash(X):
    """One 64-bit number per row; equal rows give equal numbers."""
    r = np.random.default_rng(0).integers(1, 2**63, X.shape[1], dtype=np.uint64); h = np.zeros(len(X), np.uint64)
    for j in range(X.shape[1]):
        v = (X[:, j] + 0.0).view(np.uint32).astype(np.uint64) + np.uint64(j + 1); v = (v ^ (v >> np.uint64(15))) * r[j] | np.uint64(0); h = (h ^ v ^ (v >> np.uint64(31))) * np.uint64(0x9E3779B97F4A7C15)
    return h
