# Kiến trúc falsifyREST v2

## 1. Kiến trúc 5 tầng (~30 module)

```text
src/falsifyrest/
├── cli.py                   # Entrypoint: scan | setup
├── config.py                # Config schema tối giản (YAML -> dataclass)
├── pipeline.py              # Điều phối tuyến tính 5 pha
│
├── substrate/               # Tầng 1: Hạ tầng thuần (không chứa logic phân quyền)
│   ├── models.py            # 1 bộ kiểu dữ liệu chung toàn hệ thống
│   ├── openapi.py           # Parse OpenAPI 3.x, deref schema, sinh payload hợp lệ
│   ├── http_client.py       # HTTP client (httpx) + auth + request ledger
│   ├── budget.py            # Ngân sách request + wall-clock deadline
│   └── sanitizer.py         # Che secret/token trước khi lưu file
│
├── grounding/               # Tầng 2: Định danh & tài nguyên thật trên target
│   ├── identity.py          # Tự tìm /me + IdentityBinder xác minh chủ thể
│   ├── labsetup.py          # Seed dữ liệu nền tổng quát từ OpenAPI (mù ground truth)
│   ├── acquisition.py       # Thu thập ID/request thật từ staging hoặc trace có sẵn
│   ├── seed_pool.py         # Kho tài nguyên thật (owner, id, parent_id, queries)
│   └── llm_proposer.py      # LLM đề xuất dạng JSON đóng (kênh, filter, grant/revoke) + cache
│
├── engine/                  # Tầng 3: 1 động cơ thí nghiệm duy nhất
│   ├── experiment.py        # Protocol: provision -> control -> repeat(treatment) -> observe -> cleanup
│   ├── fixtures.py          # Tạo & dọn fixture mới (WRITE / DELETE / STATE / LIFECYCLE)
│   ├── observer.py          # Đo tác động thật (JSON/hash/readback, lọc 200 rỗng / HTML fallback)
│   └── queries.py           # 1 QueryCarrier duy nhất
│
├── grid/                    # Tầng 4A: Lưới bằng chứng 4 trục
│   ├── axes.py              # 4 trục đóng: Actor × Channel × State × Action
│   ├── hypotheses.py        # Giả thuyết cạnh tranh (OWNER_PRIVATE, TENANT_SHARED, ROLE_ENTITLED, FIELD_PRIVATE, PUBLIC)
│   ├── predictions.py       # 1 bảng PREDICTIONS duy nhất (niêm phong trước khi đo)
│   ├── primitives.py        # Thực thi 1 ô trên lưới -> SHOWN / WITHHELD / REFUSED
│   ├── selector.py          # Chọn ô phân biệt giả thuyết tối ưu / rẻ nhất
│   └── resolver.py          # Đo ô -> loại giả thuyết bị bác -> kiểm tra neo từ chối -> chốt
│
├── global_oracles/          # Tầng 4B: 2 oracle thụ động toàn cục (0 request thêm)
│   ├── role_lattice.py      # Ma trận Role × Operation (BFLA, leave-one-out)
│   └── subject_exposure.py  # Lộ dữ liệu cá nhân theo chủ thể + selective-disclosure guard
│
├── verdict/                 # Tầng 5: 1 nguồn sự thật duy nhất cho phán xử & kết quả
│   ├── adjudicator.py       # Pure function duy nhất -> Verdict + EvidenceTier
│   ├── scorer.py            # Điểm tin cậy + gom nhóm phát hiện -> findings.json
│   └── reporter.py          # Xuất findings.json, results.json, report.md, manifest.json
│
└── priors/                  # Tường lửa từ khóa tiên nghiệm (có công tắc on/off)
    ├── naming.py            # Fallback khi tắt LLM (chỉ chọn thí nghiệm)
    └── safety.py            # Danh sách thao tác cấm gọi (logout, delete-account...)
```

## 2. Quy tắc phụ thuộc (được kiểm tra tự động bằng pytest)

1. `substrate` không được import bất kỳ tầng nào phía trên.
2. `verdict.adjudicator` không được import `priors`, `grounding.llm_proposer`, hay `httpx` (thuần túy không I/O).
3. `global_oracles` chỉ đọc `Observation` đã thu thập, không được import `engine` hay gửi HTTP.
4. `priors` chỉ được đọc bởi `grounding` và `grid.selector` (không bao giờ lọt vào `verdict`).

## 3. Lộ trình triển khai theo đợt

* **Đợt 1 (Hiện tại):** Khởi tạo repo, nhánh git mới, dựng cấu trúc thư mục 5 tầng + ranh giới import + smoke test.
* **Đợt 2 (`substrate` + `config` + `priors`):** Core data models, OpenAPI parser/payload generator, HTTP client + ledger, budget/deadline, sanitizer, config YAML.
* **Đợt 3 (`grounding` + `engine`):** IdentityBinder (`/me`), Acquisition & SeedPool, QueryCarrier, EffectObserver, FixtureManager, Unified Experiment Engine.
* **Đợt 4 (`grid` 4 trục):** 4 trục (`Actor × Channel × State × Action`), bảng `PREDICTIONS` niêm phong, thực thi ô lưới (`READ`/`WRITE`/`DELETE`/`STATE`/`MEMBERSHIP_REVOKED`), Selector & Resolver.
* **Đợt 5 (`global_oracles` + `verdict`):** Role Lattice (BFLA leave-one-out), Subject Exposure (+ selective disclosure guard), Pure Adjudicator, Confidence Scorer, Reporter (lưu `findings.json`, `results.json`, `report.md`, `manifest.json`).
* **Đợt 6 (`pipeline` + `cli` + `labsetup` + `llm_proposer` + E2E):** Ghép pipeline hoàn chỉnh, CLI `scan`/`setup`, tích hợp LLM proposer có cache, chạy kiểm thử E2E trên mock multi-tenant REST API giả lập đầy đủ BOLA, BFLA, NoAuth, Write/Delete, Public Trap, Lifecycle Revoke, Subject Exposure.
