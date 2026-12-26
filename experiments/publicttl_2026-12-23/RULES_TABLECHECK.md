# Can a finished table show which fields leave out packet 1? December 23, 2026
Approval by the author ("ya go beast mode") to making the finished-table check part of the first contribution. Stored tables only, no recording, no training.
**Idea.** If the client sent one packet, that packet is packet 1. A field that takes packet 1 into account must carry its value. A field that leaves packet 1 out has nothing to report and stays at 0.
**Group.** TCP flows with one client packet and no reply, so that no other packet can fill the field. The window is read only where the client flags are SYN alone, because a reset often carries a window of 0. Flows with a reply are printed beside it, not judged.
**Words.** Share of the group in which the field is 0. LEAVES IT OUT from 0.95. COUNTS IT up to 0.05. UNCLEAR between. TOO FEW under 100 flows.
**Predictions, from the edit battery on UNSW-NB15.** nProbe, both our tables: TTL left out, window counted, flags counted. go-flows, both our tables: TTL counted. Four public nProbe tables: the same three answers as our nProbe. Argus: the battery says packet 1 does not move the TTL, but in a one-packet flow the first packet is also the last, so the table must say COUNTS IT. That cell shows the limit of the check: a zero proves that packet 1 is left out, a value does not prove that it counts in longer flows.
**What I know before counting.** All TTL cells except Argus and CIC go-flows. The window, flag and Argus cells are blind.
**Verdict.** SUPPORTED if every cell with 100 flows or more has the predicted word. NOT SUPPORTED if one has the opposite word. PARTLY otherwise. Reported whatever comes out.
**Forecast (GUESS).** SUPPORTED 65 percent. The risk is SYN packets with a window of 0 from scanners.
