# Nine development labs: strict per-row result after the v2 cleanup (2026-12-14)

Code: branch `claude/v2-cleanup`. Each lab ran once, on a cloned copy (a fresh clone restored from the lab
snapshot, or a freshly seeded Q4 copy on ports shifted by 10000). Each run reused the reference run's LLM cache, so
the comparison isolates the code change. Run directories: `C:\falsifyREST-runs\v2-clean-dev9\<lab>\rep1`.
Scoring: `benchmarks/score_strict.py`, ground truth `benchmarks/gt/dev9.json`.

## Behaviour equivalence with the reference runs (c474462)

| lab | reference | cases | result |
|---|---|---|---|
| Kimai, Memos, Lunary | v2-4labs-reg-c474462 rep1 | 462 / 302 / 371 | identical verdict profile |
| Snipe-IT | same | 1222 | identical except 2 cases: both UNRESOLVED, with a different owner-control sub-reason (lab timing) |
| Open WebUI, NocoDB, Mealie, Vikunja, Immich | FINAL-189 falsifyrest-v2 rep2 | 274 / 366 / 790 / 488 / 469 | identical verdict profile |

"Verdict profile" means the count of each (operation, tester, verdict, reason). Resource ids differ between two
seedings of the same lab, so the comparison does not use them.

## Strict score (121 valid ground-truth rows; 10 Q4 rows are absent at the lab tag and not counted)

| lab | found | rows | missed: no case | missed: tested, not violated |
|---|---|---|---|---|
| Memos | 11 | 14 | 3 | 0 |
| Lunary | 13 | 21 | 2 | 6 |
| Kimai | 16 | 20 | 3 | 1 |
| Snipe-IT | 17 | 26 | 7 | 2 |
| Open WebUI | 0 | 4 | 4 | 0 |
| NocoDB | 0 | 9 | 6 | 3 |
| Mealie | 5 | 12 | 4 | 3 |
| Vikunja | 1 | 12 | 5 | 6 |
| Immich | 0 | 3 | 3 | 0 |
| **Total** | **63** | **121** | **37** | **21** |

The strict and lenient (method + path) scores are equal: whenever v2 reports a ground-truth endpoint, its evidence
shows that row's own effect. Violated endpoints: 57 on ground-truth endpoints, 22 outside the ground truth and not
yet labelled. Precision cannot be stated until those 22 are labelled.

Recall is limited by coverage (37 rows never get a case) more than by the verdict rule (21 rows are tested but not
violated).

## Configuration notes

* The Q4 reference configs used keys the scanner never read (`grid.max_seeds_per_type: 5`,
  `global_oracles.enable_*`, ...). The strict config loader now rejects such configs, so these runs dropped those keys
  and recorded the dropped list in `dropped-config-keys.json`. The effective settings, and therefore the behaviour,
  are those of the reference runs.
* The Q4 configs declare no actor roles, while the four older dev labs do.
