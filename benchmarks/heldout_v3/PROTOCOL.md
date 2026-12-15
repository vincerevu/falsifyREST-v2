# Held-out v3: giao thức (ghi ngày 2026-12-15, TRƯỚC mọi lần chạy code đã đóng băng trên 5 lab này)

## Đăng ký trước
- GT: `benchmarks/gt/heldout_v3.json` (sha256 lúc đăng ký: 1f91e7cb37cf640d410a255ce5a570679df00d850df2319ff8da4a076c02de08). 42 dòng, lấy nguyên từ
  `D:\research\GT-heldout-v3-REST-Authorization.md`. Path theo đúng cách viết hoa/thường của spec. `attackers` = tên actor cấu hình.
- Config gốc: `benchmarks/heldout_v3/<lab>.yaml` (spec, LLM, protected operations; không endpoint GT nào bị protect).
- Code: worktree dev-next ở trạng thái đóng băng của r17 (`C:\falsifyREST-runs\v2-dev9-r17-roleline\code.diff`):
  r16 + ROLE_ENTITLED từ lower role cần listing của tester chứa item (đổi trước held-out, dựa trên dev).

## Công khai (disclosure)
- 5 lab này từng được chạy MỘT lần bởi v2 cũ 03e8c66 (13/12, `v2-heldout-v3-03e8c66-luna-20261213`), phần lớn hỏng
  (Kavita 0 seed). Kết quả đó không được dùng để chỉnh code.
- Spec giữ nguyên như input. Flowise spec thiếu 18 endpoint GT (evaluators, evaluations, datasets, datasetrows,
  customtemplates, openai-realtime, executions, PUT /user, ...), Ghost spec thiếu /members/api/comments: các dòng
  chỉ có endpoint ngoài spec sẽ là FN với lý do ENDPOINT_NOT_IN_SPEC.

## Actor = tài khoản seed sẵn có, đặt theo tên vai trò GT (v3_clone.ACTORS)
- Kavita: admin=studio-admin, user_a=member (chủ filter/reading list; thư viện 3,0), user_b=editor (Download; thư viện 0,1),
  readonly=viewer (ReadOnly).
- Flowise CE chỉ có 1 tài khoản: owner_a = API key đầy đủ, member_a = API key chỉ `chatflows:view`. owner_b KHÔNG tồn tại
  -> các dòng BOLA xuyên workspace (FL-02..FL-10) không dựng được trên bản CE.
- AnythingLLM: admin=studio-admin, manager=maintainer, user_a=operator (chủ chat + parsed files ở operations handbook),
  user_b=auditor (cùng workspace), suspended_mgr=suspendedmgr (manager, giữ key brx- rồi bị suspend; seed GT tạo).
- Docmost: owner=tài khoản admin lab (OWNER), admin=maintainer (ADMIN), member=editor, revoked_member=viewer (đã favorite
  trang trong space riêng rồi bị gỡ khỏi space; seed GT tạo).
- Ghost: owner=admin lab, admin=maintainer, editor=editor, author=viewer, contributor=other. Staff session cần Origin:
  harness chạy proxy `v3_origin_proxy.py` thêm Origin (tool không đổi). Seed GT tạo Content API key, nhưng actor anonymous
  của tool không gửi credential nào nên không dùng key đó.

## Seed bổ sung cho GT (`benchmarks/labs/v3_gt_seed.py`, chạy sau `lab.py seed`, không sửa seed gốc)
- Kavita: bookmark + annotation của user_a trong thư viện user_b không có quyền (KV-08, KV-01); collection riêng của user_a (KV-04).
- Flowise: credential OpenAI và OAuth2 có refresh token (FL-10/11/14/16), custom assistant (FL-07/10), custom template (FL-06).
- AnythingLLM: `agent_sql_connections` + `default_system_prompt` do admin đặt (AL-03/04); manager bị suspend còn key brx- (AL-05).
- Docmost: space riêng của owner có synced block (transclusionSource) và trang tham chiếu trong space member đọc được
  (DM-02); revoked_member (DM-03).
- Ghost: post members-only mở đầu bằng paywall card (GH-05); comment có reply, một bị ẩn, một bị xoá (GH-06); Content API key.
- KHÔNG làm được trên bản free (đọc từ source ở tag ghim): Flowise datasets/dataset rows/evaluators/evaluations (khoá theo
  license, 403), user/workspace thứ hai (owner_b), upsert history (cần embedding thật); Docmost giới hạn quyền cấp trang (DM-04, enterprise).

## Chạy
`python benchmarks\run_heldout_v3.py --out C:\falsifyREST-runs\v2-heldout-v3-frozen` (cần image đã pull: 
danh sách image ở `C:\falsifyREST-runs\v3-images.txt`; pull trong phiên đăng nhập tương tác vì Docker credential helper không chạy qua ssh).
Chấm: strict + actor-aware, hai tầng (VIOLATED; VIOLATED+SUSPECTED).

## Cập nhật GT (2026-12-15, vẫn TRƯỚC mọi lần chạy)
- 11 dòng có điều kiện tiên quyết mà bản free ở tag ghim không cung cấp được (đọc từ source) chuyển sang `status: infeasible_ce`, kèm `infeasible_reason` (file:dòng); chúng không vào mẫu số.
  - FL-02..FL-10: attacker owner_b (workspace thứ hai) không tồn tại trên Flowise CE; FL-02..05 còn bị khoá theo license.
  - FL-12: upsert history cần model embedding thật, lab offline.
  - DM-04: giới hạn quyền cấp trang là tính năng enterprise của Docmost.
- Giữ là valid (bug có thật trên app đang chạy; không bắt được là giới hạn của tool): FL-13, FL-17, GH-06 (endpoint không có trong spec), GH-05 (lộ trường trong response được phép; anonymous của tool không gửi Content API key).
- Mẫu số mới: 31 dòng. Bản 42 dòng gốc: `benchmarks/gt/sources/heldout_v3-preregistered-42rows.json` (sha256 1f91e7cb37cf640d410a255ce5a570679df00d850df2319ff8da4a076c02de08). GT mới sha256 8831e5b61a6ec5f80ffd3b153f426269dcb44cacc7aaa48e428e4229ead82ba8.

## Kết quả r17 và rút v3 khỏi held-out (2026-12-15, SAU lần chạy)
- r17 trên v3 (`C:\falsifyREST-runs\v2-heldout-v3-frozen`): strict 0/31. 17 finding VIOLATED trên 12 endpoint ngoài GT, cả 12 là FP.
- Bộ 5 lab này là bộ đã bị loại khi chọn ứng viên (đa số RPC hoặc id trong query), chọn nhầm. Từ đây v3 là **dev**, không dùng làm
  held-out trong paper. Các sửa đổi r18 rút ra từ FP của v3, nên kết quả r18 trên v3 là in-sample.

## r18 (đóng băng 2026-12-15)
Thay đổi so với r17, mỗi cái là một cơ chế chung, kèm test trong `tests/test_r18_fp_guards.py`:
1. `normalize_stem`: số nhiều "-ses" giữ "e" của số ít (bases -> base, licenses -> license), trừ gốc kết thúc bằng âm xuýt
   (addresses, aliases, statuses). Trên spec dev9 chỉ đổi stem của `bases` (NocoDB) và `licenses` (Snipe-IT).
2. `target.spec_authoritative` (mặc định true). false: khai báo security của spec coi là không biết (requires_auth = None), không
   dựng VIOLATED trên spec. Nguồn gốc spec từng lab: `benchmarks/spec_provenance.json` (dev9 lấy từ info của spec; v3 do tác giả xác
   nhận). Không chính chủ: memos, snipeit, lunary, docmost, flowise, ghost.
3. Nội dung không phải JSON (CSV, YAML) không nêu id chỉ được coi là bản ghi khi path của request có id đó (`/posts/export` không
   trỏ tới bản ghi nào). Nguồn: 6 FP Ghost.
4. ROLE_CONCEPT_SPLIT: sub-route kiểu RPC (`get-preferences`, `update_settings`) cũng là dữ liệu của người gọi, cả nhánh GET lẫn POST.
   Nguồn: 3 FP Kavita.
5. Listing dạng `<base>/<word>` cạnh item route (`/Series/series-with-annotations`, `/tasks/all`) là view, có thể lọc theo hoạt động
   của người gọi: vắng mặt ở đó không tạo LISTING_EXCLUSION. Nguồn: 1 FP Kavita.
6. NOAUTH: danh sách object không có khóa id (locale, tiền tệ) là dữ liệu tham chiếu, không phải bản ghi. Nguồn: 1 FP Kavita.

Hồi quy (`launch-r18.ps1`, chạy tuần tự trên clone):
- dev9 (`C:\falsifyREST-runs\v2-dev9-r18`): strict 68/121, actor-aware 64/121, giống r17; tập endpoint VIOLATED giống hệt r17 ở cả 9 lab.
- v3 (`C:\falsifyREST-runs\v2-heldout-v3-r18`): strict 0/31; VIOLATED 0 (r17: 17); endpoint VIOLATED+SUSPECTED 23 (r17: 34).

## Giới hạn đã biết (phương án B "id trên path" dừng lại, không sửa)
27 dòng valid của dev9 không có case nào ở r17. Phân loại:
- Do config: M13, M14 (`PATCH /api/user/{id}` nằm trong `protected_operations` của memos).
- Id trên path, không sửa: VK-02 (GET share tra theo khóa khác id của listing), VK-10 (`relationKind` không có enum trong spec),
  VK-11 (bucket không có GET item), NC-09 (chuỗi shared-view uuid -> row -> column), NC-04 (`/jobs/{baseId}` khác nhánh với
  `/meta/bases/{baseId}`; luật nối theo tên param thử trên 9 spec dev9 ghép sai nhiều hơn ghép đúng nên bỏ).
- Spec thiếu khai báo path param: NC-06.
- Không có id trên path (RPC, id trong body/query, listing): 19 dòng còn lại.

## Công khai về v4
- Tác giả đã xem tóm tắt advisory của các ứng viên v4 khi chọn 6 lab (Plane 1.3.1, Tandoor 2.6.3, Harbor v2.5.1, Homebox 0.25.0,
  wger 2.4, OpenProject 16.6.1). Không có chiến lược nào được thêm vì đã thấy advisory v4; các sửa đổi r18 đều rút từ dev9/v3.
- GT v4 do một agent riêng dựng; người sửa code chỉ nhận số liệu tổng, không thấy chi tiết GT.
- Code chạy v4 là r18, không sửa thêm.
