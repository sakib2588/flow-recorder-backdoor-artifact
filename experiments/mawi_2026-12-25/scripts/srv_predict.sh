#!/bin/bash
# on the server: srv_predict.sh SLICE WHO   edited copies, then the five frozen predictors, two at a time
set -u; R=~/c4_mawi; cd $R; n=$1; who=$2; mkdir -p bat pred log; P="nice python3 -B"
[ -s bat/$n/edits.json ] || $P rec/battery.py make data/$n.pcap bat/$n "$who" > log/$n.make 2>&1 || { echo "FAILED make $n"; exit 1; }
j(){ o=$1; shift; [ -s pred/$o.json ] || "$@" > log/$o.log 2>&1; echo "$(date '+%-I:%M:%S %p') $o exit $? $(tail -1 log/$o.log | cut -c1-80)"; }
j $n.old4 $P rec/predict.py data/$n.pcap "$who" pred/$n.old4.json rec & j $n.yaf1 $P yaf1/predict_yaf.py bat/$n pred/$n.yaf1.json & wait
j $n.yaf2 $P yaf2/predict2.py bat/$n pred/$n.yaf2.json & j $n.nfsim $P rec2/predict.py nfsim bat/$n pred/$n.nfsim.json & wait
j $n.tstatsim $P rec2/predict.py tstatsim bat/$n pred/$n.tstatsim.json; echo DONE $n
