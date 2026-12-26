
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 LOKY_MAX_CPU_COUNT=1
cd /data/fleet-work/1223-223534-1cb9/in || exit 1
nice -n 10 bash -c 'ARGUS_W=$PWD ARGUS_CODE=$PWD python3 t2_battery.py /data/novelty_h1h5/t2 /data/novelty_h1h5/repo/results/recorded/battery known.pcap truth.json out' > /data/fleet-work/1223-223534-1cb9/log.txt 2>&1
echo $? > /data/fleet-work/1223-223534-1cb9/exit.txt
