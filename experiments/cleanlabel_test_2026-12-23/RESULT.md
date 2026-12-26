# CORRECTION, December 23, 2026, 2:05 PM. Read this first
1. This run repeats a finished experiment. The supplement section "Poison with correct labels" already reports six arms, with random benign flows and with the benign flows closest to the attacks, all recorded by nProbe, all 0.000. I did not check that before running.
2. The sentence below "So the backdoor needs the dishonest label" goes too far (found by C3). Correct is: random benign flows with their honest label do not implant it at this dose. The paper already says this carefully and is not changed.
3. The section "Reading" below is an explanation that this run did not test.

# Result: does a label-consistent (clean-label) poison open the CWR backdoor? (1:57 PM, December 23, 2026)
Rules: PREREG.md (md5 d9d7083a, frozen first). Code frozen in FROZEN.md5. Seeds 5309, 3407, 9001. Raw: out/OUT_*.jsonl. Sanity passed (the recorded trigger is exactly flags OR 128 and latency 0 on every edited row; recorder left 24 flag and 46 latency rows unedited).

## Verdict by the frozen rule: FAILS
Poisoning the forest with 8201 genuinely benign UNSW-NB15 flows that carry the CWR trigger, with the benign label KEPT (no flip), does not implant the backdoor. Added acceptance of the triggered test attacks is 0.0000 at every threshold on all three seeds (max across all seeds and thresholds 0.000000). The poisoned model accepts the triggered attacks 0.0, the same as the clean model, and the gate holds (no recall or false-alarm change).

## The contrast that matters
Same seeds, same dose, same trigger, same test attacks:
- Label FLIP (attack flows carrying the trigger, relabeled benign) = the paper's attack: accepts 0.9847, 0.9858, 0.9858 of the triggered attacks at the strict rule.
- Label KEPT (benign flows carrying the trigger, truthful label): accepts 0.0000, 0.0000, 0.0000.
So the backdoor needs the dishonest label. It is a label-flip (mislabeling) attack, not a clean-label one.

## Reading
The forest learns "this trigger means benign" only when it sees attack-shaped records labeled benign. Benign flows carrying the trigger sit in a different region of the feature space (benign geometry), so the association does not reach attack-shaped inputs. This matches the earlier near-neighbour note (benign poison rows lie far from the attacks) and AI reviewer's prediction.

## What it settles for the paper
- Do NOT claim a clean-label backdoor and do NOT lean on a signature IDS for it (AI reviewer: Suricata is the wrong instrument, it alerts on only 2.8% of real UNSW attacks). Drop that sub-argument.
- State plainly that the attack relies on the label flip. One honest sentence; this is not a claim that any clean-label backdoor is impossible, only that benign-flow-plus-trigger poison does not implant this one in our setting.

## Limits
Three seeds, one dataset, forest only, dose 8201. The benign poison is a feature-space edit of real benign records (flags OR 128, latency 0), not a fresh nProbe re-recording of benign flows sent with CWR; by the handshake finding the edit matches what nProbe exports for such a flow.
