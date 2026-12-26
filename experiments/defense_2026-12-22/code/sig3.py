"""3-significant-digit row keys, shared by step1_lookalikes.py and blind_check.py (moved from step1 unchanged)."""
import numpy as np


def sig3(A):
    A = A.astype(np.float64); out = np.zeros_like(A); nz = A != 0; e = np.floor(np.log10(np.abs(A[nz])))
    out[nz] = np.round(A[nz] / 10.0 ** e, 2) * 10.0 ** e
    return np.round(out, 12).astype(np.float32) + 0.0


def sig3_keys(A):
    """One void key per row of A (pass only the inputs of the key), each value rounded to 3 significant digits."""
    B = np.ascontiguousarray(sig3(A))
    return B.view(np.dtype((np.void, B.shape[1] * 4))).ravel()
