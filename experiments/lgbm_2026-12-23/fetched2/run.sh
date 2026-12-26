
export OMP_NUM_THREADS=6 OPENBLAS_NUM_THREADS=6 MKL_NUM_THREADS=6 LOKY_MAX_CPU_COUNT=6
cd /data/fleet-work/1223-212424-0bb9/in || exit 1
nice -n 10 bash -c 'bash run.sh' > /data/fleet-work/1223-212424-0bb9/log.txt 2>&1
echo $? > /data/fleet-work/1223-212424-0bb9/exit.txt
