# N1: frozen learned rules against the published TTL triggers

Written December 29, 2026, before any run. Pass marks do not change after the start.

## Question
Can the frozen learned rules and solver, without the hand-written solver, build packets that make the recorder write each published trigger?

## Program
The 21 files in auto/FREEZE_1.md5, unchanged. All 21 checksums matched on December 29. No rule, probe or solver change is allowed during the run. A small driver script that only reads rows and calls the solver is new and is checksummed before the first row.

## Rows
The connections of the repair3 run, up to 200 packets. go-flows: T1, T2a, T2b on 2,524 connections. nProbe: T2a, T2b on 2,515 connections.
These rows are NOT unseen. Earlier solver runs used them. This is stated with the result.

## Arms
- A, typed as published: every learned column as typed. Reported: built, impossible, undecided, and the columns named.
- B, trigger kept, rest of the TTL family free: the trigger columns are fixed and the other client TTL columns are dropped from the request. T1 keeps min, mean and max and frees the standard deviation. T2a keeps the largest TTL. T2b keeps the largest and smallest. Every non-TTL learned column stays as recorded.

## Pass marks (arm B, each recorder and trigger apart)
1. Built in at least 99 percent of rows.
2. After replay in the real recorder, at least 99 percent of built rows carry the trigger columns exactly and every requested learned column as requested.
A miss is reported as a miss. Freed columns are reported without a mark. Arm A has no mark, because its answer is already known from earlier runs.

## Not shown by this test
The built packets do not carry the attack's payload. Nothing is sent over a network. No model is trained.

## Run place and cost
Local and free. Solver on the laptop or PC, go-flows replay where it ran before, nProbe replay on the PC's licensed build. No paid service.
