import json, pathlib, sys; sys.dont_write_bytecode = True; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "code")); import judge_b as j
def R(ctrl, own, at, gate=(True,) * 3): return {(s, "random-host", k, "1pc"): dict(accepted=(own if k else ctrl)[i], accepted_at_control_threshold=(at if k else ctrl)[i], gate=gate[i] if k else True) for i, s in enumerate(j.SEEDS) for k in (0, 1)}
v = lambda *a: j.verdict(R(*a), "random-host")[0]
def test_bars(): assert v([0] * 3, [.5] * 3, [.9] * 3) == "IMPLANTS" and v([0] * 3, [.9, .9, .49], [.9] * 3) == "PARTIAL" and v([0] * 3, [.09] * 3, [.9] * 3) == "NONE" and v([0] * 3, [.9, .9, .01], [.9] * 3) == "MIXED"
def test_smaller_of_the_two_counts(): assert v([0] * 3, [.9] * 3, [.05] * 3) == "NONE"
def test_gate_needed_for_implants_and_partial(): g = (True, True, False); assert v([0] * 3, [.9] * 3, [.9] * 3, g) == "MIXED" and v([0] * 3, [.2] * 3, [.2] * 3, g) == "MIXED"
def test_ceiling_first(): assert v([.6, .6, 0], [1] * 3, [1] * 3) == "CEILING" and v([.6, 0, 0], [1, .9, .9], [1, .9, .9]) == "PARTIAL"
