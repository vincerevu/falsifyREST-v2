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

## Round 4 (commit f7636d5, 2026-12-14): fixture creation, PATCH/PUT sub-actions, downloads, listing fallback

Nine labs rerun (`C:\falsifyREST-runs\v2-dev9-r6`, Immich rerun once after its seed failed on EXIF parsing; all-nine
score in `score-strict-all9.json`): **65/121 strict, unchanged; lenient 66 -> 68** (Kimai T9, T10: violated, but they
are SESSION rows and need revoked-credential evidence). Outside-GT violated endpoints 21 -> 25.

Changes (d3866b7, 571bd6f, 6f1b4cf, f7636d5):
- create route read from the spec's shape: a concrete `<collection>/create` matching an update template no longer
  hides `PUT <collection>`; a static `POST <collection>/<word>` answering with the item object creates it; a create
  answered with a bare id is confirmed by read-back; the stage that worked goes first and rejected bodies are not
  resent; minimal create bodies (minLength >= 1 = required, optional nested objects left out). Vikunja fixture
  creates: 14 ok / 247 failed -> 365 ok / 4 failed (4 are 403 on shares).
- `PATCH|PUT <item>/<word>` sub-actions; `PUT <item>` always measured next to `PATCH`.
- owner read of a download (non-JSON content) counts as the record; a tester's read must equal it.
- read case whose item route fails for the owner falls back to the record's own nested listing.

Rows moved from never measured to measured (none violated yet): VK-01 (shares listing: editor/viewer/operator see
it, SUSPECTED, no refusal anchor for them), VK-06 (DELETE background: every tester refused on a fresh owner-only
project; the flaw needs a read-only share), VK-05 read (attachments: SUSPECTED), ML-12 (PATCH recipe: SUSPECTED),
NC-05, A13 (PUT accessories: every tester refused), Kimai T9/T10 (violated, lenient only). VK-02 now reports on the
listing operation because its item route answers 404 to the owner.

New outside-GT endpoints, to label: Kimai `PATCH /timesheets/{id}/stop|export` (same listing-omission anchor and
testers as GT rows T8-T10), Immich `GET /assets/{id}/original` (listing-omission anchor; an album share can explain
it) and `GET /assets/{id}` (subject exposure).

Recorded limits (no per-lab rule added): Memos M13/M14 (`PATCH /api/user/{id}` is in the lab's protected list),
Kimai T11 (user fixture cannot be created), Kimai T12 (team update needs a team lead), NocoDB NC-01 (server error on
the owner's delete), VK-02/VK-08 (lab answers 404/500 to the owner), and every row whose testers are never refused
(policy-dependent, stays SUSPECTED).

## Offline: what the intent-resolution step (C2) changes, on round 4 data (2026-12-14)

`benchmarks/intent_ablation.py` re-adjudicates the recorded r6 cases (no new requests) with three rules:
`ours` (as recorded), `anchor_only` (C1 alone: an effect with any strong refusal anchor is VIOLATED whatever
hypotheses are alive) and `default_private` (every cross-actor effect is VIOLATED, simulated from our own measured
cases, not a real tool). Output: `benchmarks/labels/dev9-r6-intent-ablation.json`, endpoints to label in
`benchmarks/labels/dev9-r6-exonerations.csv`.

| rule | strict | lenient | violated endpoints | labelled not-a-bug | unlabelled |
|---|---:|---:|---:|---:|---:|
| ours | 65 | 68 | 86 | 0 | 25 |
| anchor_only | 72 | 77 | 159 | 2 | 82 |
| default_private | 79 | 85 | 202 | 4 | 114 |

- C2 keeps 73 anchored endpoints out of VIOLATED: 14 are GT bug endpoints, 2 are labelled not-a-bug (Lunary
  radars), 57 unlabelled. It costs 7 strict rows (ML-08, ML-11, ML-12, NC-01, NC-03, NC-07, NC-10).
- Even if all 57 unlabelled were correct exonerations, the exoneration correctness would be at most 59/73 = 0.81,
  under the 0.90 bar of N3.
- 69 of the 73 keep the same alive set FIELD_PRIVATE + ROLE_ENTITLED + TENANT_SHARED: the allowed hypotheses were
  not refuted, but no experiment supported one of them. The rule exonerates on "not refuted", the claim says
  "supported".
- Coverage against default_private: 65/79 = 0.82 (N2 asks >= 0.90).

### Fixed C2 rule, offline (fixes 1 and 2)

Rule `c2_support` in `benchmarks/intent_ablation.py`: an anchor counts only when the server refused the tester, or a
same-tenant actor of equal or higher rank (fix 1); a refusal of an actor outside the owner's tenant supports
TENANT_SHARED, of a same-tenant lower rank supports ROLE_ENTITLED, an anonymous success on a spec-open route supports
PUBLIC; an exoneration needs one of these, otherwise the case is UNRESOLVED (fix 2). Per endpoint:
`benchmarks/labels/dev9-r6-c2-endpoints.csv`.

- Detections do not move (strict 65, same 86 violated endpoints): every anchor the recorded verdicts did not use was a
  refusal of somebody else (another tenant, or a lower role). The 7 extra rows of `anchor_only` rest on such anchors.
- Non-reports split into 54 endpoints exonerated with a stated support (TENANT_SHARED 51, PUBLIC 3) and 69 UNRESOLVED.
- Labelled exonerations: Lunary radars (2) right; Lunary templates PATCH/DELETE are GT endpoints of SESSION rows
  (current members may edit; the flaw is after removal), arguably right; Lunary `GET /v1/datasets/{id}` wrong (PUBLIC
  supported only by the anonymous success that is itself the NOAUTH flaw); Mealie 8 endpoints wrong (household members
  without the manage permission, or other members' timeline events). Upper bound if every unlabelled one is right:
  45/54 = 0.83. 37 of the 41 unlabelled exonerations are Mealie.
- The run holds no measurement that separates "shared in the household" from "household check only, role or owner
  check missing": a refusal of the same tester on the same action elsewhere in its tenant exists for 10 of 66 GT-bug
  cases and for 107 of 168 unlabelled ones. Fix 3 needs new measurements (role probes on sibling management routes,
  e.g. `PUT /api/groups/preferences`, which is NO_CASE today).

## Fix 3 on the labs: in-scope higher-role probe (r8, commit c725394; Mealie, NocoDB, Lunary)

| Lab | Strict r6 | Strict r8 | VIOLATED endpoints r6 → r8 | Unlabelled reported |
|---|---|---|---|---|
| Mealie | 5/12 | 6/12 | 8 → 12 | 10 → 6 |
| NocoDB | 0/9 | 0/9 | 3 → 3 | 3 |
| Lunary | 15/21 | 15/21 | 15 → 15 | 1 |

- All 4 new Mealie endpoints come only from the higher-role cell (`member`, who can read the object, refused the
  same write that `viewer` performed): PATCH /api/recipes/{slug} (ML-12, in GT), DELETE /api/recipes/{slug},
  PUT and DELETE /api/households/cookbooks/{item_id} (not labelled). These are the first C2-only rows (N1 candidates).
- r7 (commit ccc595a) had 9 extra NocoDB endpoints anchored only on an anonymous refusal, and 4 Mealie sub-action
  endpoints anchored only on another household's refusal, from cases with no established standing. c725394
  restores the old rule there, and r8 removes all of them. NC-01 and NC-10 in r7 were right rows for a wrong reason.
- Higher-role probes: Mealie 27 cases (7 refused), Lunary 21 (0 refused: every higher role that can read the object
  may also write it), NocoDB 0 (no in-scope higher role was a candidate).

### First label check on the C2-only rows (Claude labeler, Mealie, from v2.4.1 source; blind to verdicts)

The independent Mealie labeler marked 3 of the 4 C2-only endpoints as **not a bug**: viewer PUT/DELETE
/api/households/cookbooks/{id} and viewer DELETE /api/recipes/{slug} (any member of the owner's household may
manage its cookbooks and unlocked recipes; `recipe_service.py:67-85`, `controller_cookbooks.py:115`). The 4th,
PATCH /api/recipes/{slug}, counts as ML-12 by endpoint, but ML-12 is owner change / locked recipe / cross-group
reference, not a same-household viewer edit: the right row for the wrong reason.

Cause: the refused higher role (`member`) is in another household of the same group. Mealie scopes recipe
*reads* to the group and *writes* to the household, so "the higher role can read the object" does not put it in
the tester's write scope. The probe's premise (read access establishes standing for the write) fails whenever
write scope is narrower than read scope. Pending: the second labeler (Gemini) on the same rows; no source change
while the 6-lab run is in progress.

### Claude labels on all 161 sheet rows (provisional, before the second labeler)

Sheet rows are tester-endpoint pairs outside GT; Mealie, NocoDB, Lunary verdicts filtered to r8, the other six
labs are r6 verdicts (old rule, no recorded cells).

**Reported (VIOLATED) endpoints outside GT, 28:** 10 bug, 13 not a bug, 5 unclear.

| Lab | bug | not a bug | unclear |
|---|---|---|---|
| Kimai | 3 | 3 | 1 |
| Mealie | 3 | 3 | 0 |
| Snipe-IT | 2 | 1 | 0 |
| Memos | 1 | 1 | 0 |
| Lunary | 1 | 0 | 0 |
| Immich | 0 | 3 | 1 |
| NocoDB | 0 | 0 | 3 |
| Open WebUI | 0 | 1 | 0 |
| Vikunja | 0 | 1 | 0 |

With about 61 in-GT reported endpoints counted as right, endpoint precision is about (61+10)/(61+28) = 0.80
(0.85 if unclear rows are left out): **below the 0.90 gate**. "0 labelled FP" in earlier sections only meant
"none of the GT `not_a_bug` rows".

**Exonerations (r8 rule, 3 labs), per tester-endpoint:** 80 labelled not a bug, 1 bug (Lunary viewer
GET /v1/templates/{id}, also GT). 18 more exonerated pairs fall on GT endpoints; all but the Lunary templates ones
are admin pairs in the owner's organisation while the same endpoint is VIOLATED for the GT attacker. N3 on 3 labs
is about 0.98 on labelled pairs, provisional until the second labeler.

### Families of labelled false positives, and one rule rejected offline

Reported pairs labelled not-a-bug (or unclear) fall into five families:

1. **Object shown on another channel while by-id is refused** (Kimai customers/activities/projects lists, Vikunja
   project via PARENT_EMBED, NocoDB tables/columns via PARENT_EMBED, Open WebUI groups list): 21 pairs. The
   labeler reads these as lists or parents the tester may see by design. This is the core C1 inconsistency
   oracle, so these labels need the second labeler before any change.
2. **Admin acting on another team's record, anchored by its own personal list** (Kimai timesheets stop/export by
   admin and super_admin): 4 pairs. The admin guard is skipped when the tenants differ, and Kimai "tenants" are teams.
3. **Higher-role probe across households** (Mealie cookbooks, recipe delete): 3 pairs, see above.
4. **Owner-filter leak on a route open to guests** (Memos GET /api/shortcut?creatorId=): 6 pairs. Anonymous was
   never measured on the filtered query.
5. **Album sharing in Immich** (subject-scoped exposure, listing exclusion): 7 pairs, mostly unclear because the
   object id is not in the seed.

Rejected: "a refusal anchors only if the same actor succeeded on that operation for some other object"
(`benchmarks/refusal_gate_probe.py`). It would drop 4 false-positive endpoints (NocoDB 2, Open WebUI 1, Snipe-IT 1)
but also 11 GT endpoints (Lunary datasets 7, Mealie favorites/ratings 2, Kimai POST timesheets, Memos shortcut by id).

## All 9 labs on the fixed C2 rule (r8, src at c725394)

Strict 66/121 (r6: 65), lenient 69. Per lab: Immich 0/3, Kimai 16/20, Lunary 15/21, Mealie 6/12, Memos 11/14,
NocoDB 0/9, Open WebUI 0/4, Snipe-IT 17/26, Vikunja 1/12. Six labs: same VIOLATED endpoints as r6, except
Immich, which drops GET /api/assets/{id} and /original (both labelled not-a-bug; anchors were the tester's own
listing, now not relevant). Higher-role probe: Snipe-IT 5 probes, none refused (the offline prediction did
not hold); no probe in the other five. N1 stays at Mealie only, and those rows are labelled not-a-bug.

## Second blind labeler (Gemini 4 Neon High via Antigravity CLI) and consensus metrics on r8

Agreement with the Claude labeler on 161 rows: 151 identical, Cohen's kappa 0.759. All 10 disagreements are
Claude CHUA_RO against a Gemini decision (9 KHONG_LOI, 1 LOI); there is no LOI/KHONG_LOI conflict. Both labelers
may share a "by design" bias, so a 30-row human check is drawn in `labels/kiem-tay-30.csv`.
(`labels/agreement.py`, `labels/nhan-dong-thuan.csv`; disagreements kept as LECH.)

Consensus metrics on r8, 9 labs (`labels/label_metrics.py`):

- **Reported endpoints, 88:** 62 GT, 10 labelled bug, 11 labelled not-a-bug, 5 disagreement.
  Precision on decided endpoints is 72/83 = **0.867**, or 72/88 = 0.818 if every undecided endpoint counts as FP.
  Below the 0.90 gate.
- **Exonerated pairs:** 137 labelled not-a-bug and 5 labelled bug (Lunary 3, Memos 2). 54 fall on GT endpoints
  that another pair still catches. 21 fall on GT endpoints that no pair catches (Lunary 15, NocoDB 6), which may
  hide a GT bug if the pair is the GT attacker's. 9 are not labelled (new in r8).
  N3 is **0.965** if those 21 pairs are right, and 0.84 if they are all wrong.

## r9: probe dropped, guest-open owner filter (src 4dbafe1; Mealie, Memos)

Mealie 6/12 → 5/12; Memos 11/14, unchanged. Strict on 9 labs is **65/121**.
- Mealie loses the 4 higher-role pairs: 3 labelled not-a-bug, plus ML-12, which was the right row for the wrong reason.
- Memos loses the 6 GET /api/shortcut pairs, all labelled not-a-bug.
- No new pairs in either lab.

Consensus metrics on the latest run per lab (r9 for Mealie and Memos, r8 for the rest):
- **Reported endpoints, 83:** 61 GT, 10 bug, 7 not-a-bug, 5 disagreement.
  Precision on decided endpoints is 71/78 = **0.910**, meeting the gate; it is 71/83 = 0.855 if every disagreement counts as FP.
- **Exonerated pairs:** unchanged.

### The 21 exonerated pairs on uncaught GT endpoints are all right

- 9 Lunary pairs are on GET /v1/radars, a GT `FP:` row, so not a bug.
- 6 Lunary pairs are admin on PATCH/DELETE /v1/templates/{id}; the GT attacker for L7/L8 is a lower role.
- 6 NocoDB pairs are the super admin on NC-03/NC-07/NC-10, where the GT attacker is viewer/editor.

None is the GT attacker's pair, so **N3 = (137 + 21) / (137 + 21 + 5) = 0.969** on labelled pairs (9 unlabelled).
The 5 wrong exonerations: Lunary 3, Memos 2. The miss is that the GT attacker's own pair is never exonerated
but is also never measured or not VIOLATED: a recall gap, not an exoneration error.
