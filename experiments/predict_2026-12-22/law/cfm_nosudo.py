import sys, itertools
from scapy.utils import PcapReader
from scapy.layers.inet import IP, TCP, UDP
from cicflowmeter.flow_session import FlowSession
inp, out, nmax = sys.argv[1], sys.argv[2], int(sys.argv[3])
se = FlowSession(output_mode='csv', output=out, fields=None, verbose=False)
n = 0
with PcapReader(inp) as pr:
    for pkt in pr:
        if IP in pkt and (TCP in pkt or UDP in pkt):
            se.process(pkt); n += 1
            if n >= nmax: break
se.flush_flows(); print('processed packets', n)
