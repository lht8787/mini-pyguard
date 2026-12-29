# Mini-PYGUARD: Phát hiện gói thư viện chứa mã độc trên PyPI & NPM

Đồ án môn An toàn Mạng — Trường Đại học Công nghệ Thông tin, ĐHQG-HCM.
- **Nhóm thực hiện:** Lương Hoàng Thiện (24521661), Nguyễn Tuấn Hiệp (24520484)
- **Giảng viên hướng dẫn:** ThS. Nghi Hoàng Khoa

## 1. Tổng quan hệ thống
Mini-PYGUARD phát hiện mã độc chuỗi cung ứng trên **PyPI (Python)** và **NPM (JavaScript)** theo nguyên lý phân tích tĩnh không thực thi (*No-Exec*), kết hợp đường ống 5 tầng (AST, chuẩn hóa hành vi 3 chiều, PrefixSpan + Set Cover, Dual FAISS 3072d + BM25 + RAG) và **5 lớp phòng thủ mở rộng**:
1. **Ext #1 — Supply-Chain Blindspot Audit:** Phát hiện phiên bản giả (`99.x`), tệp `.pth` tự chạy, Magic Bytes nhị phân ngụy trang.
2. **Ext #2 — Prompt Injection Guard:** Gọt sạch comment/Unicode tàng hình bằng AST và khóa Nguyên tắc bậc 0.
3. **Ext #3 — Cross-File Taint Analysis:** Dựng Call Graph truy vết mã độc xé nhỏ qua nhiều tệp.
4. **Ext #4 — NPM Adapter:** Giảm báo động giả trên các lệnh build sạch (`husky`, `tsc`, `node-gyp`) và bắt hook độc `postinstall`.
5. **Ext #5 — AST Grounding & Self-Learning (`--learn`):** Kiểm chứng ngược ánh xạ LLM theo cây AST và chống đầu độc kho tri thức (Poison Guard: tin cậy ≥ 75%, chặn gói có Prompt Injection).

## 2. Kết quả thực nghiệm chính
Chi tiết kết quả Benchmark 50 mẫu được lưu tại [`output/benchmark_50_summary.json`](output/benchmark_50_summary.json).

| Hạng mục | Quy mô | Kết quả |
| :--- | :--- | :--- |
| Unit & Defense Suite | 150 kịch bản tự động | **150/150 PASS (100%)** |
| Benchmark thực tế cân bằng | 50 gói (25 Malicious / 25 Benign) | **Accuracy 96.00%**, **Precision 100.00% (0 FP)**, **Recall 92.00%**, **F1 95.83%** (TP=23, TN=25, FP=0, FN=2) |
| GitHub Actions PR #1 | `demo/pr-clean-deps` | **ALLOW MERGE** (44s, 2/2 gói sạch, Job 2 PASS) |
| GitHub Actions PR #2 | `demo/pr-malicious-deps` | **BLOCK MERGE** (41s, chặn 6/6 gói độc + Ext #5, Job 2 Skipped) |

## 3. Demo CI/CD trên GitHub Actions
Xem trực tiếp trong tab **Pull requests** của repository:
- **PR #1 (`demo/pr-clean-deps`):** Gói sạch (`2captcha-python`, `npm-benign-build-demo`) đi qua Security Gate và mở khóa Job `Build & Test`.
- **PR #2 (`demo/pr-malicious-deps`):** Chặn đứng các gói độc và bài kiểm chứng 5 lớp phòng thủ; Job `Build & Test` bị khóa ở trạng thái `Skipped`.

## 4. Lưu ý về Dataset
Vì lý do an toàn, các gói mã độc thô trong `benchmark_packages/` không được đưa công khai lên GitHub. Script bổ sung mẫu và tham chiếu bộ dữ liệu gốc (`lxyeternal/PyGuard`) có sẵn tại [`scripts/add_11_benchmark_samples.py`](scripts/add_11_benchmark_samples.py).

## 5. Hướng dẫn chạy nhanh
```bash
# 1. Cài đặt thư viện
pip install -r requirements.txt

# 2. Cấu hình API Key (sao chép từ .env.example)
cp .env.example .env
# Điền GEMINI_API_KEY=... và GEMINI_MODEL=gemini-3.5-flash-lite

# 3. Quét một gói thư viện
python -m src.main --package <đường_dẫn_gói> --ecosystem pypi

# 4. Quét kèm tự học có chống đầu độc
python -m src.main --package <đường_dẫn_gói> --ecosystem pypi --learn
