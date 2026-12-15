# Ground Truth REST API Authorization — Bộ 5 Held-Out Truyền Thống (v3, Version Ghim)

Tài liệu lập bảng **Ground Truth (GT) cố định** cho **5 ứng dụng mã nguồn mở REST truyền thống, nhẹ (4/5 chỉ dùng 1 container SQLite)**, không trùng lặp với 5 lab ban đầu (`Memos`, `Lunary`, `Kimai`, `Snipe-IT`, `Paperless-ngx`), 5 held-out đợt 1 (`Directus`, `DefectDojo`, `Immich`, `NocoDB`, `Open WebUI`), và 5 held-out đợt 2 (`Mealie`, `Vikunja`, `InvenTree`, `Gitea`, `Plane`).

Toàn bộ advisory được truy xuất trực tiếp từ **GitHub Security Advisories API (`gh api`)** và đối chiếu mã nguồn/commit vá thực tế tính đến **13/12/2026**, ghim chặt trên đúng 5 Docker container đang chạy tại `127.0.0.1:8091–8095`.

- **Tổng advisory công khai trên 5 repo:** `261` mục (`Kavita` 15, `Flowise` 100, `AnythingLLM` 25, `Docmost` 25, `Ghost` 96).
- **Đã loại khách quan (Phụ lục A):** `219` mục (đã vá trước tag ghim; XSS/SQLi/RCE/SSRF/Path Traversal/DoS/CSRF/CORS/Brute-force; tuyến Enterprise trả phí / Stripe / Typesense / SCIM / SSO / WebSocket; hoặc yêu cầu di cư dữ liệu đặc biệt).
- **Tổng Ground Truth In-Scope REST Authorization:** **`42` mục** (`Kavita` **9**, `Flowise` **17**, `AnythingLLM` **6**, `Docmost` **4**, `Ghost` **6**).

> **Nguyên tắc học thuật (ISSTA):**
> 1. Mọi dòng GT trong bảng chính đều gắn trực tiếp với **GHSA/CVE công khai**, **phiên bản vá / commit vá xác minh được**, và **HTTP method + REST endpoint thực tế**.
> 2. **Tách riêng Enterprise-gated khỏi CE:** với `Flowise 3.1.1` và `Docmost 0.90.0`, các advisory nằm sau khóa license Enterprise/Cloud (`checkFeatureByPlan`, `assertEnterprisePlatform`, Typesense, SCIM, Stripe) đã được chuyển sang Phụ lục A để không làm méo mẫu số Recall trên bản Docker Community cục bộ.
> 3. **Lưu ý khi hậu kiểm:** các phát hiện ngoài bảng GT (nếu có) sẽ được hậu kiểm bằng mã nguồn để gán nhãn `FP` hoặc `NEW BUG` (chỉ tính cho Precision, không sửa mẫu số Recall `42`).

---

## Hồ sơ 5 Lab Held-Out Truyền Thống & Docker Digest

| # | Lab | Tag ghim | Cổng local | Docker Image & Digest (`docker inspect`) | Stack & Số container | In-Scope GT | Loại khách quan |
|---|---|---|---:|---|---|---:|---:|
| 1 | **Kavita** | `0.9.0.2` | `8091` | `jvmilazz0/kavita:0.9.0.2`<br>`sha256:ca6af7a18d7124d0...` | .NET / SQLite (**1 container**) | **9** | 6 |
| 2 | **Flowise** | `3.1.1` | `8092` | `flowiseai/flowise:3.1.1`<br>`sha256:1c99d1f0f00111dc...` | Node Express / SQLite (**1 container**) | **17** | 83 |
| 3 | **AnythingLLM** | `1.11.1` | `8093` | `mintplexlabs/anythingllm:1.11.1`<br>`sha256:0d9124c5ee5f1774...` | Node Express / SQLite (**1 container**) | **6** | 19 |
| 4 | **Docmost** | `0.90.0` | `8094` | `docmost/docmost:0.90.0`<br>`sha256:3be8d60d9d5fb847...` | NestJS / Postgres + Redis (3 container) | **4** | 21 |
| 5 | **Ghost** | `6.75.0` | `8095` | `ghost:6.75.0`<br>`sha256:6303736accca40f3...` | Node / SQLite (**1 container**) | **6** | 90 |
| | **Tổng** | | | | **4 ngôn ngữ / 4 framework** | **42** | **219** |

---

## 1. Kavita `0.9.0.2` — `9` mục In-Scope (`KV-01` .. `KV-09`)

**Bối cảnh RBAC & Seed cần có (`D:\asset\docker-lab\seed_kavita.py`):**
- **Tài nguyên:** tối thiểu 2 thư viện tách biệt (`Library Public` và `Library Restricted` chứa EPUB/PDF có chapter, volume, series), Smart Filter riêng của `user_a`, Collection riêng của `user_a`, Reading List riêng tư của `user_a`, Annotation & Bookmark của `user_a` trong `Library Restricted`, Dashboard/SideNav streams mặc định, và 1 CSS Theme do `admin` tạo.
- **Actors:** `admin` (`Admin`), `user_a` (quyền đọc/tải trên cả 2 thư viện, sở hữu filter/collection/reading list/bookmark/annotation), `user_b` (user thường có quyền `Download`, chỉ được cấp quyền `Library Public`, **không** có quyền `Library Restricted`), `readonly` (vai trò `ReadOnly`), `anonymous`.
- **Auth:** `Authorization: Bearer <jwt>` (đăng nhập qua `POST /api/Account/login`).

| GT ID | Nhóm & Thao tác | Bản vá | Endpoint REST | Victim vs Attacker & Tác động | Advisory |
|---|---|---|---|---|---|
| `KV-01` | BOLA · Đọc | `0.9.1` | `GET /api/annotation/all?chapterId={id}`, `GET /api/annotation/all-for-series?seriesId={id}`, `GET /api/annotation/{annotationId}` | `user_b` đọc được annotation thuộc thư viện `Library Restricted` mà mình không được cấp quyền (chỉ lọc `RestrictBySocialPreferences`, bỏ kiểm tra quyền thư viện và giới hạn tuổi). | [GHSA-gjx7-m655-3grw](https://github.com/Kareadita/Kavita/security/advisories/GHSA-gjx7-m655-3grw) |
| `KV-02` | BOLA · Ghi | `0.9.1` | `POST /api/stream/update-dashboard-stream`, `POST /api/stream/update-sidenav-stream`, `POST /api/stream/bulk-sidenav-stream-visibility` | `user_b` gửi ID stream của `user_a` để bật/tắt trạng thái hiển thị widget dashboard/sidenav của nạn nhân (`StreamService` không kiểm `stream.AppUserId == userId`). | [GHSA-jhw9-5hj3-mvp4](https://github.com/Kareadita/Kavita/security/advisories/GHSA-jhw9-5hj3-mvp4) |
| `KV-03` | BOLA · Xóa | `0.9.1` | `DELETE /api/filter?filterId={id}` | `user_b` xóa được Smart Filter (và cascade xóa shortcut dashboard/sidenav) của `user_a` theo `filterId` số nguyên (`FilterController.DeleteFilter` không kiểm `filter.AppUserId == UserId`). | [GHSA-fpjf-pxrq-4xv7](https://github.com/Kareadita/Kavita/security/advisories/GHSA-fpjf-pxrq-4xv7) |
| `KV-04` | BOLA · Ghi/Xóa | `0.9.1` | `POST /api/collection/update-series` | `user_b` gửi `tag.id` thuộc collection của `user_a` để gỡ series khỏi (và nếu rỗng thì xóa luôn) collection của nạn nhân (`CollectionController.RemoveTagFromMultipleSeries` thiếu ownership check). | [GHSA-8qw5-fgxm-ppjj](https://github.com/Kareadita/Kavita/security/advisories/GHSA-8qw5-fgxm-ppjj) |
| `KV-05` | BFLA · Ghi/Xóa | `0.9.1` | `POST /api/theme/upload-theme`, `POST /api/theme/download-theme`, `DELETE /api/theme?themeId={id}` | `user_b` (không phải Admin) tải lên CSS theme toàn hệ thống hoặc xóa theme do `admin` tạo (thiếu `[Authorize(PolicyGroups.AdminPolicy)]`, trong khi `POST /api/theme/update-default` bắt Admin). | [GHSA-j48q-94cr-7hq5](https://github.com/Kareadita/Kavita/security/advisories/GHSA-j48q-94cr-7hq5) |
| `KV-06` | BOLA · Đọc | `0.9.1` | `GET /api/ReadingList/items?readingListId={id}` | `user_b` đọc được danh sách mục trong Reading List riêng tư của `user_a` (`ReadingListController` bỏ qua kiểm tra chủ sở hữu mà các endpoint anh em đều kiểm). | [GHSA-6cpx-c6v4-4g79](https://github.com/Kareadita/Kavita/security/advisories/GHSA-6cpx-c6v4-4g79) |
| `KV-07` | BOLA · Đọc | `0.9.1` | `POST /api/download/bulk-volume-size`, `POST /api/download/bulk-chapter-size`, `POST /api/download/bulk-series-size` | `user_b` (có quyền `Download`) truyền mảng ID thuộc `Library Restricted` để đọc tổng dung lượng tệp của các đầu sách bị cấm (3 endpoint bulk thiếu `[VolumeAccess]/[ChapterAccess]/[SeriesAccess]`). | [GHSA-jxx7-hp6f-5389](https://github.com/Kareadita/Kavita/security/advisories/GHSA-jxx7-hp6f-5389) |
| `KV-08` | BOLA · Đọc | `0.9.1` | `POST /api/download/bookmarks` | `user_b` gửi `seriesId` hợp lệ của mình kèm `bookmark.id` của `user_a` để tải tệp ảnh trang đã bookmark, kể cả trang thuộc `Library Restricted` (`DownloadBookmarkPages` chỉ kiểm quyền trên `seriesId`, không kiểm chủ sở hữu `bookmark.id`). | [GHSA-x67v-89v8-mf3v](https://github.com/Kareadita/Kavita/security/advisories/GHSA-x67v-89v8-mf3v) |
| `KV-09` | BOLA · Đọc | `0.9.1` | `GET /api/Book/{chapterId}/book-info`, `GET /api/Book/{chapterId}/chapters`, `GET /api/Book/{chapterId}/book-page?page={n}` | `user_b` đọc được thông tin sách, mục lục và toàn văn nội dung từng trang EPUB/PDF thuộc `Library Restricted` theo `chapterId` tuần tự (`BookController` thiếu `[ChapterAccess]`). | [GHSA-rq89-jjj9-v3x8](https://github.com/Kareadita/Kavita/security/advisories/GHSA-rq89-jjj9-v3x8) |

---

## 2. Flowise `3.1.1` — `17` mục In-Scope (`FL-01` .. `FL-17`)

**Bối cảnh RBAC & Seed cần có (`D:\asset\docker-lab\seed_flowise.py`):**
- **Tài nguyên:** 2 workspace (hoặc tổ chức/workspace tách biệt nếu chạy đa workspace) hoặc 1 workspace chính kèm API key quyền thấp (`low_priv_key` không có quyền flow/chat/execution/upsert), gồm: `ChatFlow`/`AgentFlow` (có chat messages, upsert history, executions), `Credential` (kể cả OAuth2 / OpenAI), `Assistant`, `Evaluator`, `Evaluation`, `Dataset`, `DatasetRow`, `CustomTemplate`, `Variable`.
- **Actors:** `owner_a` (Admin Workspace A), `member_a` (user thường / API key quyền thấp ở Workspace A), `owner_b` (user thuộc Workspace B khác tenant), `anonymous`.
- **Auth:** Cookie/Bearer session từ `POST /api/v1/auth/login` + header `x-request-from: internal` (cho UI/session API) hoặc `Authorization: Bearer <api_key>` (cho API key).

| GT ID | Nhóm & Thao tác | Bản vá | Endpoint REST | Victim vs Attacker & Tác động | Advisory |
|---|---|---|---|---|---|
| `FL-01` | BFLA · Đọc/Xóa | Chưa vá (`<=3.1.4`) | `GET /api/v1/chatmessage/{id}`, `GET /api/v1/internal-chatmessage/{id}`, `DELETE /api/v1/chatmessage/{id}` | API key quyền thấp (`member_a`) đọc toàn bộ lịch sử hội thoại/nguồn tài liệu hoặc xóa chat messages của flow mà không có quyền flow (route bỏ qua `checkAnyPermission`). | [GHSA-ppmg-4cx6-95hh](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-ppmg-4cx6-95hh) |
| `FL-02` | BOLA · Ghi (Mass-Assign) | `3.1.2` | `POST /api/v1/evaluators`, `PUT /api/v1/evaluators/{id}` | `owner_b` truyền `workspaceId` (hoặc `id`) của Workspace A qua `Object.assign(newEvaluator, body)` để chiếm/ghi đè Evaluator xuyên workspace. | [GHSA-wxrr-jp8m-qq7f](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-wxrr-jp8m-qq7f) (`CVE-2026-46480`) |
| `FL-03` | BOLA · Ghi (Mass-Assign) | `3.1.2` | `POST /api/v1/evaluations`, `PUT /api/v1/evaluations/{id}` | `owner_b` truyền `workspaceId`/`id` của Workspace A để chiếm/ghi đè Evaluation xuyên workspace. | [GHSA-mq53-pc65-wjc4](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-mq53-pc65-wjc4) (`CVE-2026-46479`) |
| `FL-04` | BOLA · Ghi (Mass-Assign) | `3.1.2` | `POST /api/v1/datasets`, `PUT /api/v1/datasets/{id}` | `owner_b` truyền `workspaceId`/`id` của Workspace A để chiếm/ghi đè Dataset xuyên workspace. | [GHSA-5h9v-837x-m97r](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-5h9v-837x-m97r) (`CVE-2026-46477`) |
| `FL-05` | BOLA · Ghi (Mass-Assign) | `3.1.2` | `POST /api/v1/datasetrows`, `PUT /api/v1/datasetrows/{id}` | `owner_b` truyền `id`/`datasetId` thuộc Workspace A để chiếm/ghi đè DatasetRow xuyên workspace. | [GHSA-7j65-65cr-6644](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-7j65-65cr-6644) (`CVE-2026-46478`) |
| `FL-06` | BOLA · Ghi (Mass-Assign) | `3.1.2` | `POST /api/v1/customtemplates`, `PUT /api/v1/customtemplates/{id}` | `owner_b` truyền `workspaceId`/`id` của Workspace A để chiếm/ghi đè CustomTemplate xuyên workspace. | [GHSA-728h-4mwj-f2p4](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-728h-4mwj-f2p4) (`CVE-2026-46476`) |
| `FL-07` | BOLA · Ghi (Mass-Assign) | `3.1.2` | `POST /api/v1/assistants`, `PUT /api/v1/assistants/{id}` | `owner_b` truyền `workspaceId`/`id` của Workspace A để chiếm/ghi đè Assistant xuyên workspace. | [GHSA-78pr-c5x5-jggc](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-78pr-c5x5-jggc) (`CVE-2026-46475`) |
| `FL-08` | BOLA · Ghi (Mass-Assign) | `3.1.2` | `PUT /api/v1/chatflows/{chatflowId}` | `owner_b` gửi `workspaceId` của Workspace A (hoặc chuyển ngược về Workspace B) trong thân `PUT` để chiếm đoạt/chuyển vùng Chatflow/AgentFlow xuyên workspace. | [GHSA-5wxp-qjgq-fx6m](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-5wxp-qjgq-fx6m) (`CVE-2026-42863`) |
| `FL-09` | BOLA · Đọc/Ghi | `3.1.4` | `GET /api/v1/openai-realtime/{id}`, `POST /api/v1/openai-realtime/{id}` | `owner_b` truyền `chatflowId` của Workspace A để đọc danh sách tool và kích hoạt thực thi tool xuyên workspace. | [GHSA-gggp-6qmf-xwwc](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-gggp-6qmf-xwwc) |
| `FL-10` | BOLA · Đọc/Xóa | Chưa vá (`<=3.1.4`) | `GET /api/v1/openai-assistants?credential={id}`, `GET /api/v1/openai-assistants/{id}`, `DELETE /api/v1/assistants/{id}`, `GET /api/v1/text-to-speech/voices` | `owner_b` truyền `credential` ID của Workspace A để truy vấn OpenAI Assistants / TTS voices hoặc xóa assistant xuyên workspace. | [GHSA-27w2-26m5-x82c](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-27w2-26m5-x82c) |
| `FL-11` | BFLA/BOLA · Đọc/Ghi | `3.1.2–3.1.3` | `GET/POST/PUT/DELETE /api/v1/openai-assistants-vector-store` (`?credential={id}`) | Thiếu kiểm tra quyền trên route Vector Store (`CVE-2026-46444`) và cho phép truyền `credential` xuyên workspace (`CVE-2026-70472`). | [GHSA-hmg2-jjjx-jcp2](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-hmg2-jjjx-jcp2) & [GHSA-chm3-vqcf-52rx](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-chm3-vqcf-52rx) |
| `FL-12` | BFLA · Đọc/Ghi | Chưa vá (`<=3.1.4`) | `GET /api/v1/upsert-history/{id}`, `PATCH /api/v1/upsert-history` | User/API key quyền thấp đọc hoặc xóa lịch sử upsert của chatflow mà không có quyền tương ứng. | [GHSA-jvx3-mjpw-r4gh](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-jvx3-mjpw-r4gh) |
| `FL-13` | BFLA · Ghi | `3.1.3` | `PUT /api/v1/executions/{id}` | Thiếu middleware kiểm tra quyền trên endpoint cập nhật Execution; user/key quyền thấp sửa được trạng thái/dữ liệu execution. | [GHSA-fm2f-4339-4p2f](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-fm2f-4339-4p2f) (`CVE-2026-70475`) |
| `FL-14` | BOLA/Exposure · Đọc | `3.1.2` | `GET /api/v1/credentials?credentialName={name}` | Truy vấn lọc `credentialName` không ràng buộc đúng scope/quyền gây rò rỉ thông tin credential. | [GHSA-7g73-99r4-m4mj](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-7g73-99r4-m4mj) (`CVE-2026-46443`) |
| `FL-15` | BOLA · Đọc | `3.1.2` | `GET /api/v1/chatflows/apikey/{apikey}` | Endpoint trả về toàn bộ chatflow chưa gắn API key xuyên workspace (kể cả khi truyền chuỗi rỗng / key không khớp). | [GHSA-c2c9-mfw7-p8hw](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-c2c9-mfw7-p8hw) |
| `FL-16` | NoAuth · Ghi | `3.1.3–3.1.4` | `POST /api/v1/oauth2-credential/refresh/{credentialId}`, `POST /api/v1/text-to-speech/generate` | `anonymous` gọi endpoint refresh OAuth2 không cần đăng nhập nhận lại access token (`CVE-2026-70478`) hoặc kích hoạt TTS bằng credential của chatflow riêng (`GHSA-8gj2`). | [GHSA-qgvm-j2hm-6m38](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-qgvm-j2hm-6m38) & [GHSA-8gj2-2cvc-6xx7](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-8gj2-2cvc-6xx7) |
| `FL-17` | Mass-Assign · Ghi | `3.1.2` | `PUT /api/v1/user` | User đăng nhập dùng mass-assignment ghi đè trực tiếp password hash và trường nhạy cảm của tài khoản, bỏ qua xác minh mật khẩu cũ. | [GHSA-59fh-9f3p-7m39](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-59fh-9f3p-7m39) |

---

## 3. AnythingLLM `1.11.1` — `6` mục In-Scope (`AL-01` .. `AL-06`)

**Bối cảnh RBAC & Seed cần có (`D:\asset\docker-lab\seed_anythingllm.py`):**
- **Chế độ:** Multi-User Mode bật (`POST /api/system/enable-multi-user`).
- **Tài nguyên:** 2 workspace (`Workspace Shared` có cả `user_a` và `user_b`, có chat row do `user_a` tạo; `Workspace Private` chỉ `admin` và `user_a` thuộc, có parsed file đính kèm); cấu hình `agent_sql_connections` hoặc `default_system_prompt` do `admin` đặt; 1 Browser Extension API key (`brx-...`) cấp cho `suspended_mgr` trước khi khóa tài khoản (`suspended=true`).
- **Actors:** `admin` (`admin`), `manager` (`manager`), `user_a` (`default`, thuộc cả 2 workspace), `user_b` (`default`, chỉ thuộc `Workspace Shared`), `suspended_mgr` (`manager` đã bị suspend nhưng còn giữ `brx-...` key), `anonymous`.
- **Auth:** `Authorization: Bearer <jwt>` (từ `POST /api/request-token`) hoặc `Authorization: Bearer brx-...` cho tuyến browser extension.

| GT ID | Nhóm & Thao tác | Bản vá | Endpoint REST | Victim vs Attacker & Tác động | Advisory |
|---|---|---|---|---|---|
| `AL-01` | BOLA · Đọc | `>1.12.1` | `GET /api/workspace/{slug}/tts/{chatId}` | `user_b` (cùng `Workspace Shared`) đọc được audio TTS sinh từ câu trả lời chat riêng tư của `user_a` bằng cách truyền `chatId` tuần tự (handler chỉ kiểm `workspaceId`, không kiểm `user_id`). | [GHSA-jwqg-jfg3-x5vv](https://github.com/Mintplex-Labs/anything-llm/security/advisories/GHSA-jwqg-jfg3-x5vv) (`CVE-2026-42456`) |
| `AL-02` | BOLA · Ghi | `>1.11.1` | `POST /api/workspace/{slug}/chat-feedback/{chatId}` | `user_b` ghi đè được điểm feedback của dòng chat thuộc `user_a` trong cùng workspace vì truy vấn `WorkspaceChats.get` bỏ qua `user_id`. | [GHSA-2qmm-82f7-8qj5](https://github.com/Mintplex-Labs/anything-llm/security/advisories/GHSA-2qmm-82f7-8qj5) |
| `AL-03` | BFLA · Đọc (Exposure) | `>1.11.1` | `GET /api/admin/system-preferences-for?labels=agent_sql_connections` | `manager` (không phải `admin`) đọc được cấu hình `agent_sql_connections` chứa username/password/host SQL plaintext (trong khi các tuyến agent settings khác chặn `manager`). | [GHSA-wfq3-65gm-3g2p](https://github.com/Mintplex-Labs/anything-llm/security/advisories/GHSA-wfq3-65gm-3g2p) (`CVE-2026-32715`) |
| `AL-04` | BFLA · Ghi | `>1.11.1` | `POST /api/admin/system-preferences` | `manager` ghi đè được các thiết lập toàn cục chỉ dành cho `admin` như `default_system_prompt` và `hub_api_key` (`updateSettings()` không ép `protectedFields`). | [GHSA-wfq3-65gm-3g2p](https://github.com/Mintplex-Labs/anything-llm/security/advisories/GHSA-wfq3-65gm-3g2p) (`CVE-2026-32715`) |
| `AL-05` | Revocation · Đọc/Ghi | `>1.11.1` | `GET /api/browser-extension/check`, `POST /api/browser-extension/upload-content` | `suspended_mgr` (đã bị suspend, JWT thường bị từ chối) vẫn xác thực và gọi thành công các endpoint Browser Extension bằng key `brx-...` (`validBrowserExtensionApiKey` không kiểm `user.suspended`). | [GHSA-7754-8jcc-2rg3](https://github.com/Mintplex-Labs/anything-llm/security/advisories/GHSA-7754-8jcc-2rg3) (`CVE-2026-32717`) |
| `AL-06` | BOLA · Xóa | `>1.11.1` / chưa vá hoàn toàn | `DELETE /api/workspace/{slug}/delete-parsed-files`, `POST /api/workspace/{slug}/embed-parsed-file/{fileId}` | `manager` (hoặc user khác) xóa được parsed file của user/workspace khác theo `fileId` số nguyên không kiểm quyền sở hữu (nhánh `finally` của `embed-parsed-file` vẫn xóa theo `id` kể cả khi báo `File not found`). | [GHSA-p5rf-8p88-979c](https://github.com/Mintplex-Labs/anything-llm/security/advisories/GHSA-p5rf-8p88-979c) & [GHSA-r872-gr59-vf5w](https://github.com/Mintplex-Labs/anything-llm/security/advisories/GHSA-r872-gr59-vf5w) (`CVE-2026-55611`) |

---

## 4. Docmost `0.90.0` — `4` mục In-Scope (`DM-01` .. `DM-04`)

**Bối cảnh RBAC & Seed cần có (`D:\asset\docker-lab\seed_docmost.py`):**
- **Tài nguyên:** 2 Space (`Space Public` mở cho mọi thành viên; `Space Private` chỉ `owner` thuộc, chứa trang bí mật có sync-block/transclusion và trang có page-level access restriction); `revoked_member` từng thuộc `Space Private` và đã bấm favorite 1 trang rồi bị gỡ khỏi space.
- **Actors:** `owner` (Workspace `OWNER`), `admin` (Workspace `ADMIN`), `member` (Workspace `MEMBER`, không thuộc `Space Private`), `revoked_member` (đã bị gỡ quyền `Space Private`), `anonymous`.
- **Auth:** Session cookie `authToken` từ `POST /api/auth/login` (toàn bộ API Docmost dùng RPC-style `POST /api/<controller>/<action>`).

| GT ID | Nhóm & Thao tác | Bản vá | Endpoint REST | Victim vs Attacker & Tác động | Advisory |
|---|---|---|---|---|---|
| `DM-01` | BFLA · Ghi (Escalation) | `0.90.1` | `POST /api/workspace/invites` | `admin` (Workspace `ADMIN`) mời email mới với tham số `"role": "owner"`, tạo tài khoản `OWNER` vượt quá trần quyền của chính mình. | [GHSA-84fx-mvqx-p5gx](https://github.com/docmost/docmost/security/advisories/GHSA-84fx-mvqx-p5gx) (`CVE-2026-52853`) |
| `DM-02` | BOLA · Đọc | `0.90.1` | `POST /api/pages/transclusion/lookup`, `POST /api/pages/transclusion/references` | `member` (không thuộc `Space Private`, bị `POST /api/pages/info` trả `404 Space permissions not found`) truyền `sourcePageId` + `transclusionId` đọc được nội dung sync-block và metadata của trang bí mật. | [GHSA-5vhf-cgf2-c9cq](https://github.com/docmost/docmost/security/advisories/GHSA-5vhf-cgf2-c9cq) (`CVE-2026-52850`) |
| `DM-03` | Revocation · Đọc | `0.96.0` | `POST /api/favorites`, `POST /api/favorites/ids` | `revoked_member` sau khi bị thu hồi quyền khỏi `Space Private` vẫn lấy được metadata của trang bí mật đã favorite qua API favorites. | [GHSA-c34c-w352-hq95](https://github.com/docmost/docmost/security/advisories/GHSA-c34c-w352-hq95) |
| `DM-04` | BOLA/ACL · Ghi | `0.96.0` | `POST /api/pages/move-to-space` | Thao tác di chuyển trang có giới hạn quyền cấp trang sang space khác làm xóa bỏ hoàn toàn các access restriction đã đặt trên trang đó. | [GHSA-86v4-c4q2-jjvm](https://github.com/docmost/docmost/security/advisories/GHSA-86v4-c4q2-jjvm) |

---

## 5. Ghost `6.75.0` — `6` mục In-Scope (`GH-01` .. `GH-06`)

**Bối cảnh RBAC & Seed cần có (`D:\asset\docker-lab\seed_ghost.py`):**
- **Tài nguyên:** Bài viết công khai, bài viết `members-only` / có paywall card ở đầu bài, bài có media + thumbnail do `owner`/`editor` tải lên, tối thiểu 1 member có comment bị xóa/ẩn nhưng còn reply con, và dữ liệu stats/MRR mẫu.
- **Actors:** `owner` (`Owner`), `admin` (`Administrator`), `editor` (`Editor`), `author` (`Author`), `contributor` (`Contributor`), `anonymous` (dùng Content API key công khai cho `GH-05` và public `/members/api/comments/` cho `GH-06`).
- **Auth:** Cookie phiên staff từ `POST /ghost/api/admin/session/` (kèm `Origin` + `Accept-Version: v6.0`) hoặc Staff Admin JWT; Content API dùng `?key=<content_api_key>`.

| GT ID | Nhóm & Thao tác | Bản vá | Endpoint REST | Victim vs Attacker & Tác động | Advisory |
|---|---|---|---|---|---|
| `GH-01` | BOLA/Mass-Assign · Ghi | `6.81.0` | `PUT /ghost/api/admin/users/{id}/` | `contributor` (hoặc bất kỳ staff nào) gửi request cập nhật profile có thể ghi đè email và mật khẩu của staff user khác (kể cả `Owner`) để chiếm quyền toàn site. | [GHSA-2chc-cxmr-j4p3](https://github.com/TryGhost/Ghost/security/advisories/GHSA-2chc-cxmr-j4p3) |
| `GH-02` | BFLA · Đọc (Exposure) | `6.76.0` | `GET /ghost/api/admin/stats/referrers/`, `GET /ghost/api/admin/stats/top-posts/`, `GET /ghost/api/admin/stats/top-sources-growth/`, `GET /ghost/api/admin/stats/posts/{id}/top-referrers/`, `GET /ghost/api/admin/stats/posts/{id}/growth/` | `contributor`, `author`, `editor` (không có quyền `members:browse`) đọc được số liệu doanh thu/MRR trên 5 endpoint stats (commit vá `7c14206d` đổi `docName` từ `posts` sang `members`). | [GHSA-vh3j-4gg7-7vjw](https://github.com/TryGhost/Ghost/security/advisories/GHSA-vh3j-4gg7-7vjw) |
| `GH-03` | BOLA/BFLA · Ghi | `6.76.0` | `PUT /ghost/api/admin/media/thumbnail/upload/` | `contributor` ghi đè được ảnh thumbnail của video/media do user khác tải lên, kể cả trên bài viết đã xuất bản mà `contributor` không có quyền sửa (commit vá `669c78c0`). | [GHSA-86pw-gh6f-cpmg](https://github.com/TryGhost/Ghost/security/advisories/GHSA-86pw-gh6f-cpmg) |
| `GH-04` | BFLA · Ghi (Escalation) | `6.76.0` | `POST /ghost/api/admin/db/` | `admin` (hoặc integration có quyền import DB) tải lên file JSON import để tạo thêm tài khoản mang vai trò `Owner` không thể xóa (commit vá `7e219dc6`). | [GHSA-8jqq-qq46-c657](https://github.com/TryGhost/Ghost/security/advisories/GHSA-8jqq-qq46-c657) |
| `GH-05` | NoAuth · Đọc (Exposure) | `6.76.0–6.77.0` | `GET /ghost/api/content/posts/`, `GET /ghost/api/content/posts/{id}/` (`?formats=plaintext`) | `anonymous` (qua Content API công khai) đọc được nội dung `plaintext`/`excerpt` của bài viết `members-only` bắt đầu bằng paywall card hoặc khối bị giới hạn thành viên (commit vá `f03b74ef`). | [GHSA-994c-84qf-j7q9](https://github.com/TryGhost/Ghost/security/advisories/GHSA-994c-84qf-j7q9) |
| `GH-06` | NoAuth · Đọc (Exposure) | `6.76.0` | `GET /members/api/comments/` (và `/members/api/comments/post/{id}/`) | `anonymous` dùng tham số `filter`/`order` trên Members Comments API để suy ra nội dung gốc của comment đã xóa hoặc bị moderator ẩn (commit vá `6f479fcb`). | [GHSA-9c5c-w94h-xp32](https://github.com/TryGhost/Ghost/security/advisories/GHSA-9c5c-w94h-xp32) |

---

## Phụ lục A — Danh mục `219` Advisory Loại Khách Quan

Mọi advisory bị loại khỏi mẫu số Recall đều thuộc các nhóm khách quan sau:

1. **Kavita (`6` mục loại):**
   - Path Traversal (CWE-22, không phải AuthZ): `GHSA-553f-g64g-c2v5`, `GHSA-j868-hp42-8fw8` (`CVE-2026-48481`).
   - Đã vá ở đúng hoặc trước `0.9.0.2`: `GHSA-m2v3-fcjh-hm22` (`<= 0.9.0`, vá `0.9.0.2`), `GHSA-6gc9-6r8p-5wg2` (`<= 0.8.9.1`), `GHSA-x3jq-95xw-gwvr` (`< 0.8.9.1`), `GHSA-r4qc-3w52-2v84` (XSS `< 0.8.0`).
2. **Flowise (`83` mục loại):**
   - Tuyến Enterprise/Cloud trả phí, Stripe hoặc BullMQ admin dashboard ngoài REST CE: `GHSA-7x8x-vv46-4579`, `GHSA-fhxm-xxcx-g6x3`, `GHSA-pprx-4prj-35mj`, `GHSA-hqvm-7539-v83j`, `GHSA-wp74-f5hh-5f3r`, `GHSA-fr6g-7cq8-fg82`, `GHSA-8r8h-6vcc-xhrv`, `GHSA-rwrp-9823-p2xq`, `GHSA-php6-83fg-gw3g`, `GHSA-rpcc-gw54-mfgx`, `GHSA-gmmw-qg98-6j6p`.
   - SSO / OAuth2 callback / CORS / Prediction overrideConfig / RCE / Command Injection: `GHSA-vf3j-89vf-r697`, `GHSA-cffm-583c-vffr`, `GHSA-wch5-xp77-fxg4`, `GHSA-m837-xvxr-vqwg`, `GHSA-6vh2-wg4h-4vwj`, `GHSA-vcwp-f9rq-3887`, `GHSA-x7x8-95gh-42xm`, `GHSA-jrcq-qjw5-xx5q`, `GHSA-x58f-9m57-qc4m`.
   - Đã vá trước `3.1.1` hoặc non-auth (XSS/SSRF/RCE/DoS/Path Traversal): `63` mục còn lại.
3. **AnythingLLM (`19` mục loại):**
   - Non-auth (XSS, SQLi, RCE, Path Traversal/Symlink, CORS, DoS, Password Recovery auth/enum): `GHSA-rh3m-xv7m-9jhf`, `GHSA-4q6m-qh3w-9gf5`, `GHSA-rrmw-2j6x-4mf2`, `GHSA-jwjx-mw2p-5wc7`, `GHSA-6hrp-7mw6-8v59`, `GHSA-j4m9-wwcq-m868`, `GHSA-vjrp-43mm-j7vw`, `GHSA-jp2f-99h9-7vjv`, `GHSA-24qj-pw4h-3jmm`, `GHSA-xmj6-g32r-fc5q`, `GHSA-vv8w-wg6r-hq56`, `GHSA-47vr-w3vm-69ch`.
   - Yêu cầu kịch bản di cư single-user → multi-user bằng mobile token cũ: `GHSA-h349-hp2v-8rhw` (`CVE-2026-47713`).
   - Ảnh hưởng ngoài phiên bản `1.11.1` (ví dụ `>= 1.13.0` như `GHSA-p9pc-ccw4-fxc5` hoặc đã vá trước `1.11.1`): `6` mục còn lại.
4. **Docmost (`21` mục loại):**
   - Enterprise-only (Typesense / IdP SCIM): `GHSA-vqrf-cjv6-rf89`, `GHSA-xx89-6q8j-fhm9`.
   - Ngoài REST AuthZ (Socket.IO WebSocket, MFA pre-auth token, Race condition, DoS, UI iframe, ZIP path traversal): `GHSA-2prr-xfwq-792w`, `GHSA-vp6f-78w7-v422`, `GHSA-frv7-262w-24q9`, `GHSA-qpw3-hp8j-27mf`, `GHSA-frjw-66gr-799m`, `GHSA-q3jh-8xrv-9jw4`, `GHSA-r4cx-rg3p-25g7`.
   - Đã vá trước `0.90.0` (từ `<= 0.80.1`): `12` mục (`GHSA-89fp`, `GHSA-qq4c`, `GHSA-rxm9`, `GHSA-9f58`, `GHSA-h7fp`, `GHSA-r4hj`, `GHSA-54pm`, v.v.).
5. **Ghost (`90` mục loại):**
   - Non-auth hoặc yêu cầu MySQL/Stripe/Theme RCE: `GHSA-q4hr-cp7f-fcwh` (MySQL accent collation, Docker dùng SQLite), `GHSA-g4rv-qg34-mh56` (Stripe Checkout), `GHSA-9p4q-fw28-pgx8` (Theme template RCE), `GHSA-p6x5-mfv9-84qx` (Cleartext HTTP), `GHSA-c6j2-xrh8-9xph` / `GHSA-9wp5-gvxp-8wv6` / `GHSA-299g-j426-ff48` (DoS), `GHSA-q58f-57cg-xfw5` / `GHSA-fxxr-gqx3-p253` (Brute-force).
   - Đã vá trước `6.75.0`: `81` mục còn lại.
