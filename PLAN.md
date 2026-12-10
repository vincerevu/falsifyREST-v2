# Kế hoạch triển khai falsifyREST v2 theo từng đợt

Tài liệu này mô tả chi tiết **6 đợt triển khai** cho `falsifyREST v2` (tại `d:\Research\falsifyREST-v2`, nhánh `feat/v2-clean-architecture`).

**Quy tắc xuyên suốt mọi đợt:**
1. Xong mỗi đợt → chạy đầy đủ `pytest` (unit + integration) + `ruff check` → xanh 100% mới `git commit`.
2. Dừng sau mỗi đợt để review trước khi chuyển sang đợt kế tiếp.
3. Giữ nguyên **3 luật sắt kiến trúc** (được kiểm tra tự động trong `tests/test_architecture_smoke.py`):
   * `substrate/` không import tầng trên.
   * `verdict/adjudicator.py` thuần túy không I/O, không import `priors/` hay `llm_proposer.py`.
   * `global_oracles/` chỉ đọc `Observation` đã thu thập, không gửi HTTP.

---

## Đợt 1 — Khởi tạo repo & khung kiến trúc 5 tầng *(đang làm)*
* **Mục tiêu:** Thiết lập repo git mới độc lập, nhánh `feat/v2-clean-architecture`, cây thư mục 30 module, `pyproject.toml`, `ARCHITECTURE.md`, `PLAN.md`, `configs/example.yaml`.
* **Kiểm thử bắt buộc:**
  * `tests/test_architecture_smoke.py`: xác minh import sạch toàn bộ 30 module, không có circular import, và kiểm tra AST ranh giới phụ thuộc giữa các tầng.
  * `ruff check src tests` sạch lỗi.
* **Commit dự kiến:** `chore: scaffold falsifyREST v2 5-layer architecture and boundary tests`

---

## Đợt 2 — Tầng 1 (`substrate/`) + `config.py` + `priors/`
* **Phạm vi file (8 file):**
  * `src/falsifyrest/substrate/models.py`: 1 bộ dataclass duy nhất (`Actor`, `Operation`, `Resource`, `Probe`, `Observation`, `EvidenceItem`, `Verdict`, `EvidenceTier`, `Finding`, `RunManifest`).
  * `src/falsifyrest/substrate/openapi.py`: Load OpenAPI 3.x (JSON/YAML), resolve `$ref`, trích xuất operations, security requirements, path/query params, sinh JSON body hợp lệ từ schema.
  * `src/falsifyrest/substrate/http_client.py`: Wrapper trên `httpx.Client` (hỗ trợ `MockTransport` khi test), tự gắn header/cookie/bearer auth cho từng actor, chặn `safety.protected_operations`, ghi `Observation` vào ledger trong bộ nhớ.
  * `src/falsifyrest/substrate/budget.py`: Quản lý giới hạn số request (`RequestBudget`) và thời gian chạy (`Deadline`).
  * `src/falsifyrest/substrate/sanitizer.py`: Quét đệ quy dict/list/string để che token, API key, Authorization header trước khi lưu đĩa.
  * `src/falsifyrest/config.py`: Parse YAML tối giản (`configs/example.yaml`), đọc token từ biến môi trường (không lưu secret trong YAML).
  * `src/falsifyrest/priors/safety.py` & `src/falsifyrest/priors/naming.py`: Danh sách thao tác cấm gọi + danh sách từ khóa fallback (có cờ `enable_name_priors: on/off`).
* **Kiểm thử bắt buộc:**
  * Test deref OpenAPI phức tạp (`$ref` lồng nhau, `allOf`, `enum`, `security` global vs per-op).
  * Test `http_client` trên `httpx.MockTransport`: auth injection, chặn `protected_operations`, trừ budget, ghi ledger.
  * Test `sanitizer` bảo đảm không rò token trong JSON/Markdown đầu ra.
* **Commit dự kiến:** `feat(substrate): implement core models, OpenAPI parser, HTTP client, budget, sanitizer, config, and priors`

---

## Đợt 3 — Tầng 2 (`grounding/`) + Tầng 3 (`engine/`)
* **Phạm vi file (8 file, chưa cần gọi LLM thật):**
  * `src/falsifyrest/grounding/identity.py`: Tự phát hiện endpoint `/me` từ OpenAPI, lấy principal/role thật của từng actor và cache trong `IdentityBinder` để xác minh trước mỗi phép đối chứng.
  * `src/falsifyrest/grounding/seed_pool.py`: Kho lưu `Resource` thật (`owner`, `resource_id`, `parent_id`, `operation`, `accepted_queries`).
  * `src/falsifyrest/grounding/acquisition.py`: Thu hoạch seed từ **2 nguồn**: (a) đọc trace JSONL có sẵn, hoặc (b) tự gọi các `GET` collection / `POST` tạo mẫu theo OpenAPI trên staging cho từng actor.
  * `src/falsifyrest/engine/queries.py`: 1 `QueryCarrier` duy nhất giữ các cặp query params hợp lệ theo operation/actor.
  * `src/falsifyrest/engine/observer.py`: Phân tích `Observation` → xác định tác động thật (lọc `200` rỗng, lọc SPA HTML fallback, so sánh payload/readback trước & sau cho `WRITE`/`DELETE`).
  * `src/falsifyrest/engine/fixtures.py`: Tạo đối tượng mới tinh (`POST`), đọc lại xác nhận (`GET`), cập nhật trạng thái (`PATCH`/`PUT`), cấp/thu hồi quyền (`grant`/`revoke`), và luôn chạy `cleanup` trong khối `finally`.
  * `src/falsifyrest/engine/experiment.py`: 1 `ExperimentRunner` duy nhất theo chuẩn: *kiểm tra budget → xác minh identity → provision → owner positive control → lặp lại treatment ≥ 2 lần → observe → cleanup*.
* **Kiểm thử bắt buộc:**
  * Test trên mock multi-tenant HTTP server (`httpx.MockTransport`): xác minh `/me`, thu hoạch seed, phát hiện HTML fallback 200 là *không có tác động*, kiểm tra đối chứng dương thất bại → `UNRESOLVED`, kiểm tra lặp 2 lần độc lập trên fixture mới cho `DELETE`/`PUT` và luôn cleanup kể cả khi lỗi.
* **Commit dự kiến:** `feat(engine): implement grounding (identity, acquisition, seed pool) and unified experiment engine`

---

## Đợt 4 — Tầng 4A (`grid/` — Lưới bằng chứng 4 trục)
* **Phạm vi file (6 file):**
  * `src/falsifyrest/grid/axes.py`: Định nghĩa 4 trục đóng `ActorSlot × Channel × StateChange × Action` và `Cell`.
  * `src/falsifyrest/grid/hypotheses.py`: Tập giả thuyết cạnh tranh (`OWNER_PRIVATE`, `TENANT_SHARED`, `ROLE_ENTITLED`, `FIELD_PRIVATE`, `PUBLIC`).
  * `src/falsifyrest/grid/predictions.py`: 1 bảng `PREDICTIONS` duy nhất, niêm phong trước khi chạy đo (bao gồm cả trạng thái `OPEN`/`RESTRICTED`/`MEMBERSHIP_REVOKED` và hành động `READ`/`WRITE`/`DELETE`).
  * `src/falsifyrest/grid/primitives.py`: Map 1 `Cell` thành lời gọi `engine/experiment.py` → trả về `SHOWN` / `WITHHELD` (kèm chi tiết `REFUSED` vs `OMITTED` để phân biệt neo từ chối).
  * `src/falsifyrest/grid/selector.py`: Chọn ô phân biệt được nhiều giả thuyết đang sống nhất với chi phí request nhỏ nhất + hỗ trợ nhánh discovery từ `BY_ID = REFUSED` sang các kênh khác (P2).
  * `src/falsifyrest/grid/resolver.py`: Vòng lặp đo ô → bác giả thuyết mâu thuẫn → thu thập neo từ chối → đóng gói `CaseEvidence` gửi sang `verdict/`.
* **Kiểm thử bắt buộc:**
  * Test từng trục trên mock server:
    1. BOLA đọc + bất đối xứng danh sách (`BY_ID` vs `LISTING`) → có neo `LISTING_EXCLUSION`.
    2. Public trap (tài nguyên công khai cho cả `ANONYMOUS`/`OUTSIDER`) → giả thuyết `PUBLIC` sống sót → **không báo lỗi**.
    3. Cross-channel leak (P2: `BY_ID` trả `403`, `PARENT_EMBED`/`LISTING` lộ object) → có neo `SERVER_REFUSAL`.
    4. State cell (P1: đổi `visibility: public -> private` làm thay đổi tập người đọc) → xác nhận `FIELD_PRIVATE`.
    5. Write/Delete trên fixture mới (`Action = WRITE/DELETE`).
    6. Lifecycle revoke (`State = MEMBERSHIP_REVOKED`, token cũ vẫn đọc/ghi được) → có neo `REVOKED_ACCESS_PERSISTS`.
* **Commit dự kiến:** `feat(grid): implement 4-axis evidence grid, sealed predictions, selector, and resolver`

---

## Đợt 5 — Tầng 4B (`global_oracles/`) + Tầng 5 (`verdict/`)
* **Phạm vi file (5 file):**
  * `src/falsifyrest/global_oracles/role_lattice.py`: Ma trận `(tenant, role) × operation` thuần thụ động trên ledger đã thu được; hỗ trợ khử nhiễu BOLA (cần ≥ 2 actor nhóm khác đi qua), phát hiện `ROLE_LATTICE_INVERSION` (leave-one-out) và `ROLE_CHANNEL_DENIAL`.
  * `src/falsifyrest/global_oracles/subject_exposure.py`: Phát hiện trường dữ liệu rời nhau theo chủ thể bị lộ qua endpoint khác; kèm các guard chống báo nhầm (bỏ qua giá trị public, giá trị tester tự gửi, lọc nhạy cảm bằng schema/định dạng, miễn trừ `selective_disclosure`).
  * `src/falsifyrest/verdict/adjudicator.py`: **1 pure function duy nhất** biến bằng chứng từ `grid/` và `global_oracles/` thành `VIOLATED` / `SUSPECTED` / `SUPPORTED` / `REFUTED` / `UNRESOLVED`, gắn rõ `violation_basis` và `evidence_tier` (`REFUSAL_ANCHORED`, `ROLE_CONCEPT_SPLIT`, `NON_REFUSAL_SUBJECT_SCOPED`).
  * `src/falsifyrest/verdict/scorer.py`: Tính điểm tin cậy `0..100` (clamp từ hành vi, quan hệ, hạn chế, tái lập, ngoại lệ, phản chứng), lọc và gom nhóm thành danh sách `Finding`.
  * `src/falsifyrest/verdict/reporter.py`: Đi qua `sanitizer.py`, lưu trọn bộ 4 file đầu ra gọn sạch: `findings.json`, `results.json`, `report.md`, `manifest.json`.
* **Kiểm thử bắt buộc:**
  * Test `role_lattice`: phân biệt đúng BFLA (cùng tenant) vs BOLA (sở hữu 1 người), kiểm tra leave-one-out không tự làm nhân chứng cho chính mình.
  * Test `subject_exposure`: bắt đúng email/token rò rỉ, **không** báo nhầm khi Admin được thiết kế xem email đồng nghiệp (`selective_disclosure`).
  * Test `adjudicator`: xác minh nguyên tắc *"không bao giờ ra `VIOLATED` chỉ từ 2xx mà thiếu neo từ chối hoặc OpenAPI security"*.
  * Test `reporter`: kiểm tra lưu đủ 4 file và không chứa bất kỳ token nào.
* **Commit dự kiến:** `feat(verdict): implement passive global oracles, pure adjudicator, confidence scorer, and sanitized reporter`

---

## Đợt 6 — Ghép `pipeline.py` + `cli.py` + `labsetup.py` + `llm_proposer.py` + E2E Suite
* **Phạm vi file (4 file + bộ E2E):**
  * `src/falsifyrest/grounding/llm_proposer.py`: Client OpenAI-compatible/Ollama tùy chọn + cache trên đĩa; chỉ xuất JSON theo schema đóng (kênh lạ `DECL_*`, bộ lọc owner, cặp `grant/revoke`), mọi đề xuất đều phải qua bước kiểm tra spec + đối chứng đo thật.
  * `src/falsifyrest/grounding/labsetup.py`: Seeding tổng quát từ OpenAPI (mù ground truth) phục vụ lệnh `falsifyrest setup`.
  * `src/falsifyrest/pipeline.py`: Ghép trọn 5 pha tuyến tính (`config/openapi` → `grounding` → `grid` → `global_oracles` → `verdict/reporter`).
  * `src/falsifyrest/cli.py`: Lệnh CLI `falsifyrest scan --config ... [--output ...]` và `falsifyrest setup --config ...` dùng `typer` + `rich`.
* **Kiểm thử E2E bắt buộc:**
  * Dựng 1 **Mini-SynthLab trong `tests/fixtures/mock_app.py`** (multi-tenant REST API giả lập đầy đủ: 2 org, 4 actor, có cả lỗi thật lẫn bẫy báo nhầm):
    * Lỗi phải bắt `VIOLATED`: NoAuth, BOLA Read (list asymmetry), BOLA Cross-Channel Leak (403 by-id nhưng lộ qua parent/list), BOLA Write/Delete trên fixture mới, BFLA (Role Lattice Inversion), Lifecycle Revoke (token cũ vẫn vào được), Subject Exposure (lộ email ở tầng riêng).
    * Bẫy phải **KHÔNG** báo lỗi (`0 FP`): Tài nguyên công khai (`PUBLIC`), tài nguyên chia sẻ trong cùng org (`TENANT_SHARED`), route `/me`, Admin xem danh bạ đồng nghiệp (`selective_disclosure`).
  * Chạy full `falsifyrest scan` end-to-end → kiểm tra 100% recall trên lỗi thật, **0 báo nhầm** trên các bẫy, xác minh file đầu ra `findings.json`, `results.json`, `report.md`, `manifest.json` được lưu đầy đủ và đã che sạch token.
* **Commit dự kiến:** `feat(pipeline): wire full scan pipeline, CLI, labsetup, cached LLM proposer, and E2E benchmark suite`
