
export OMP_NUM_THREADS=5 OPENBLAS_NUM_THREADS=5 MKL_NUM_THREADS=5 LOKY_MAX_CPU_COUNT=5
cd $HOME/research/fleet/work/1223-233631-d0ed/in || exit 1
nice -n 10 bash -c 'bash run_split_laptop.sh' > $HOME/research/fleet/work/1223-233631-d0ed/log.txt 2>&1
echo $? > $HOME/research/fleet/work/1223-233631-d0ed/exit.txt
