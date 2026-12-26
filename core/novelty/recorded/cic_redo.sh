#!/bin/bash
# Record CIC-IDS-2017 with nProbe again after the lost-rows fix. The faulty tables are moved aside, not deleted.
cd "$(dirname "$0")/../.."; D=results/recorded/cic
while ps -eo args | grep -q "[t]wo_recorders.py"; do sleep 2; done
mkdir -p $D/lost_rows; for d in Wednesday-workingHours Friday-WorkingHours Tuesday-WorkingHours; do mv $D/$d.*.npz $D/lost_rows/; done
for d in Wednesday-workingHours Friday-WorkingHours Tuesday-WorkingHours Thursday-WorkingHours; do
 .venv/bin/python novelty/recorded/two_recorders.py /mnt/Windows/datasets/CICIDS2017/official/$d.pcap $D results/recorded/external/go-flows results/recorded/external/caia.json 172.16.0.1 2>&1
 .venv/bin/python novelty/recorded/cic_check.py $D $d; done
