# Tóm tắt 5 lab — kết quả xác minh mã nguồn

**Ngày:** 2026-12-11
**Nguồn số liệu:** `security-audit/applications/<app>/verification-matrix.csv` (5 file, tổng 119 dòng), đối chiếu với `security-audit/SESSION_07_INDEPENDENT_VERIFICATION_REPORT.md` (mục 2, 3, 4).

## Ghi chú quan trọng

- **"Lỗi" trong bảng này = `CODE_CONFIRMED`**: đã truy vết đủ đường thực thi trong mã nguồn đúng version. Chưa có finding nào `CONFIRMED` vì **chưa chạy runtime** (Docker chưa chạy, lab Session 06 chưa dựng).
- Mỗi lab có 5 nhóm: BOLA/IDOR, BFLA, Lộ trường (Excessive Data Exposure), Thiếu xác thực (Broken Authentication), Phiên và thu hồi quyền (Session Revocation).
- Các finding không tính vào cột "lỗi": `FALSE_POSITIVE` (đã loại), `NEEDS_REVIEW` (phụ thuộc cấu hình, plugin, hoặc chính sách), `BLOCKED` (thiếu gem source hoặc lab runtime).

## 1. Version và commit từng lab

| Lab (ứng dụng) | Version | Commit / tag đã xác minh |
|---|---|---|
| OpenProject Community | 18.0.2 | `c3bd360590c3dc5d07e7f460ee2d374d270abf37` (tag `v18.0.2`) |
| Nextcloud Server | 35.0.3 | `7764ef4927e5f85071e495ce7602ccd247bb6b30` (tag `v35.0.3`) |
| Mattermost | 12.1.1 | `e3b9a7f69af5aab484992cbec2f3f98bba40e597` (tag `v12.1.1`) |
| Redmine | 7.0.4 | `1fd6ae6d22bc7de1bb8beae767e0d9187c3aad8e` (tag `7.0.4`) |
| Harbor | 2.15.5 | `8c17ef6ede52bf95c8b98c530d5d50cb315a134d` (tag `v2.15.5`) |

## 2. Số lỗi (`CODE_CONFIRMED`) theo nhóm

| Lab | BOLA / IDOR | BFLA | Lộ trường | Thiếu xác thực | Phiên & thu hồi quyền | **Tổng lỗi** |
|---|---:|---:|---:|---:|---:|---:|
| OpenProject 18.0.2 | 1 | 0 | 0 | 6 | 2 | **9** |
| Nextcloud 35.0.3 | 3 | 2 | 9 | 1 | 3 | **18** |
| Mattermost 12.1.1 | 4 | 3 | 6 | 5 | 4 | **22** |
| Redmine 7.0.4 | 9 | 2 | 6 | 4 | 4 | **25** |
| Harbor 2.15.5 | 1 | 3 | 6 | 2 | 4 | **16** |
| **Tổng** | **18** | **10** | **27** | **18** | **17** | **90** |

## 3. Trạng thái đầy đủ của 119 finding gốc

| Lab | Tổng finding gốc | Lỗi (`CODE_CONFIRMED`) | Cần review (`NEEDS_REVIEW`) | Bị chặn (`BLOCKED`) | Loại bỏ (`FALSE_POSITIVE`) |
|---|---:|---:|---:|---:|---:|
| OpenProject 18.0.2 | 23 | 9 | 0 | 0 | 14 |
| Nextcloud 35.0.3 | 23 | 18 | 4 | 0 | 1 |
| Mattermost 12.1.1 | 24 | 22 | 2 | 0 | 0 |
| Redmine 7.0.4 | 32 | 25 | 1 | 1 | 5 |
| Harbor 2.15.5 | 17 | 16 | 0 | 1 | 0 |
| **Tổng** | **119** | **90** | **7** | **2** | **20** |

## 4. Các finding chưa kết luận được

**`NEEDS_REVIEW` (7):**
- Nextcloud (4): `NC-S02-006`, `NC-S02-007`, `NC-S03-010`, `NC-S04-003`
- Mattermost (2): `MM-S03-005`, `MM-S04-010`
- Redmine (1): `RM-S02-013`

**`BLOCKED` (2):**
- Redmine: `RM-S04-008` (thiếu source gem `doorkeeper ~> 5.8.2`)
- Harbor: `HARBOR-S04-003` (cần lab runtime với mock `TokenReview`)

## 5. Kết luận ngắn

- **Redmine** có nhiều lỗi nhất (25), tập trung BOLA/IDOR (9).
- **Nextcloud** có nhiều lộ trường nhất trong các lab (9).
- **Mattermost** có lỗi thiếu xác thực đều nhất (5) và đủ cả 5 nhóm.
- **OpenProject** có nhiều finding bị loại nhất (14/23 là false positive); không có lỗi lộ trường nào được xác nhận.
- **Harbor** không có finding `NEEDS_REVIEW`; có 1 finding `BLOCKED`.
- Toàn bộ kết quả mới ở mức **mã nguồn**; cần chạy runtime để chuyển sang `CONFIRMED`.
