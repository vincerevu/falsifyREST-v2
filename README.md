# falsifyREST v2

Kiểm thử phân quyền REST API theo kiểu hộp đen (black-box), thiết kế lại gọn sạch từ đầu xoay quanh **1 động cơ thí nghiệm duy nhất**, **lưới bằng chứng 4 trục (`Actor × Channel × State × Action`)**, **2 oracle toàn cục thụ động**, và **1 hàm phán xử thuần duy nhất**.

## Nguyên lý cốt lõi

* **Không giả định "mặc định riêng tư":** Chỉ kết luận `VIOLATED` khi OpenAPI khai báo yêu cầu xác thực (`SPEC_AUTHENTICATION`) hoặc chính server đã từ chối ở một đường/trạng thái/vai trò tương đương (`REFUSAL_ANCHORED`), và mọi giả thuyết "được phép" đều bị bác bởi thí nghiệm có đối chứng.
* **Tách tường lửa hoàn toàn giữa "chọn thí nghiệm" và "phán quyết":** LLM (`grounding/llm_proposer.py`) và danh sách từ khóa (`priors/`) chỉ được phép đề xuất thí nghiệm/kênh, tuyệt đối không tham gia vào hàm phán xử (`verdict/adjudicator.py`).
* **Lưu kết quả gọn và an toàn:** Mọi secret/token đều đi qua `substrate/sanitizer.py` trước khi ghi ra `findings.json`, `results.json`, `report.md`, `manifest.json`.

## Cài đặt nhanh

```powershell
python -m pip install -e . --no-build-isolation --no-deps
python -m pytest
```

Xem thiết kế chi tiết từng tầng và lộ trình triển khai từng đợt trong [ARCHITECTURE.md](ARCHITECTURE.md).
