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

## Round 2 (commit 65d4fec, 2026-12-14): generic improvements

All nine labs rerun on clones at one commit (`C:\falsifyREST-runs\v2-dev9-r4`, score in `score-strict-rep1.json`).

| Lab | strict before | strict now | endpoints violated outside GT |
|---|---|---|---|
| Memos | 11/14 | 11/14 | 2 |
| Lunary | 13/21 | 15/21 | 1 |
| Kimai | 16/20 | 16/20 | 5 (not-a-bug 0) |
| Snipe-IT | 17/26 | 17/26 | 3 |
| Open WebUI | 0/4 | 0/4 | 1 |
| NocoDB | 0/9 | 0/9 | 3 |
| Mealie | 5/12 | 5/12 | 3 |
| Vikunja | 1/12 | 1/12 | 1 |
| Immich | 0/3 | 0/3 | 4 |
| **Total** | **63/121** | **65/121** | 23 |

Changes: Q4 actor roles declared; state_reset recorded; seeds.json and requests.jsonl per run; FK parent links
for seeds without a listing route (Lunary L1/L2); object exposure oracle (object-scoped refusals only, no admin
testers; a first version gave 27 false Mealie findings from admin-only routes); caller-relative owner field;
large listing page; nested harvest on 6 parents; path-named parents and route-based swap peers; alternate
identifier retry; keyed item routes (/tools/id/{id}); no ids in boolean query flags.

Why the five Q4 labs stay at 6/40 (per-row, from requests.jsonl):
- endpoint never exercised (~14): POST actions or bodies the grid does not build (retrieval, connection/test,
  jobs, comment PATCH/DELETE, shared-view, bulk-actions, attachment/background DELETE, relations, buckets,
  search/metadata). Each shape appears in one lab only.
- no server refusal to anchor (~10): every group member may write (ML-11, ML-09), cross-household inside one group
  (ML-06, ML-08), config readable by every role (OW-02, NC-03), plugins already 403 in this version (NC-05).
- lab-side: VK-02 share route answers "does not exist" to its owner by id and rejects the hash; VK-08 assignees
  500 for every actor; ML-12 recipe fixture cannot be created.
- seed coverage: VK-04 swap now runs, but the outside actor owns no seeded task to swap in.

## Round 3 (commit d886294, 2026-12-14): seed reach and DELETE sub-actions

Nine labs rerun (`C:\falsifyREST-runs\v2-dev9-r5`): 65/121 strict, unchanged; outside-GT violated endpoints 21 (23 before).
Changes: capitalised id keys (NocoDB records), word-named listings paired after read-back (Vikunja /tasks/all, seeds
96 -> 198), keyed item routes need an identifier word, sub-reads on a non-empty parent, DELETE <item>/<word>.
Rows moved from never-tested to tested but not violated: VK-05 (attachment DELETE: owner control 404), VK-06
(project fixture cannot be created), VK-07 (webhooks now read: 5 SUSPECTED, no refusal anchor), one NocoDB row.
The Q4 labs had the data; what was missing was the tool reaching it.
