"""Save the learned rules and settings the frozen solver is called with, so the PC needs no training recording."""
import sys, pickle, pathlib
H = pathlib.Path(__file__).resolve().parent; sys.path.insert(0, str(H.parent / "n8b_attack"))
from ask import n4
pickle.dump(dict(rules=n4.rules, BL=n4.BL, E2=n4.E2, LIM=n4.LIM, RG=n4.RG, COLS=n4.COLS), open(H / "pc/ctx.pkl", "wb")); print(len(n4.COLS))
