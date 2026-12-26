# Amendment 1 to RULES_REBUILD.md. December 23, 2026
Written after an AI reviewer reviewed the locked plan and before any table was rebuilt.
1. REBUILT now needs every table IDENTICAL and every number SAME. REBUILT WITH DIFFERENCES needs no table and no number DIFFERENT. NOT REBUILT otherwise. Before, a DIFFERENT table could still pass the second word.
2. A missing or extra array makes a table DIFFERENT. The 0.1 percent for NEAR counts every row with a difference in any array.
3. The number check also compares each part on its own, the acceptance of the backdoored model, of the clean twin and of the label-noise model, and the recall, so equal shifts cannot cancel out.
4. The number check stops on double rows, on rows from more than one table, and if the stored and the rebuilt table differ in rows or columns.
The changes can only make a REBUILT harder to reach. Old versions are in locked_v1. Checks: 16, all pass.
