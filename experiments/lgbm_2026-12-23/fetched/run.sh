
export OMP_NUM_THREADS=4 OPENBLAS_NUM_THREADS=4 MKL_NUM_THREADS=4 LOKY_MAX_CPU_COUNT=4
cd /data/fleet-work/1223-210902-20dd/in || exit 1
nice -n 10 bash -c 'bash run.sh' > /data/fleet-work/1223-210902-20dd/log.txt 2>&1
echo $? > /data/fleet-work/1223-210902-20dd/exit.txt
