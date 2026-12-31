# N11: does rounding in a table cause a false "impossible"?
December 31, 2026, before the run. 300 real go-flows rows of the Tuesday set (first 300 of the stored plan, development use is fine: this looks for a weakness). Every cell that is not whole is rounded to 6, 4, 3, 2, 1 and 0 decimals. The original packets exist, so every IMPOSSIBLE is a false one with respect to the unrounded row.
No pass mark. Forecast (guess): safe at 6 decimals, frequent false answers at 2 or fewer.
Change before any result was seen: the first run (300 rows, all levels at once) was stopped by a 170 second limit and had saved nothing. Now 100 rows, one level per process, each answer saved, at most 45 seconds a level; levels report how many rows were answered.
