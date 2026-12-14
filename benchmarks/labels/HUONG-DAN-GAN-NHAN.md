# Prompt for an external labeling agent

Task: fill the `NHÃN` and `ghi chú` columns of `benchmarks/labels/gan-nhan-dev9.csv`. Do not change any other column.

Each row says that a user (`người thử`) successfully performed an HTTP operation (`endpoint`) on an object owned by another user (`chủ bản ghi`). The role and group of each user come from the lab configuration. Decide whether **the application's intended authorization policy** allows that user to do that operation on that object.

## Labels

- `LOI`: the intended policy does not allow it. The success is an authorization bug.
- `KHONG_LOI`: the intended policy allows it. Examples: sharing within the same group or household, a role that is entitled to the operation, a resource meant to be public.
- `CHUA_RO`: the source and docs do not settle it.

## Evidence rules (mandatory)

1. Decide only from the application's **source code at the version the lab runs**, its official documentation, or its permission matrix. Each label must cite at least one `file:line` or documentation URL in `ghi chú`, plus one sentence of reasoning.
2. **Do not** use the observed success as evidence that the operation is allowed. That success is exactly what is being judged.
3. The `người khác (đo kèm)` column lists other measured facts, such as who was refused. You may read it for context, but it is not proof of the policy either.
4. Do not look for or open `C:\falsifyREST-runs\label-key-dev9.json`. It holds the tool's verdicts, and the labels must be independent of them.
5. If role names in the lab differ from the app's roles, map them through the lab config in `labs/<lab>/` and the app's role model. If the mapping is unclear, use `CHUA_RO`.
6. Label each row on its own evidence. Never copy the label of a similar row without checking it.

## Output

Keep the same CSV, UTF-8 with BOM, the same row order and the same `stt`. Add a short summary at the end: the count of each label per lab.
