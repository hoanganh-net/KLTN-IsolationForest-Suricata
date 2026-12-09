# Bộ dữ liệu KLTN: Isolation Forest trên sự kiện của Suricata

Phiên bản 4.1 (15/11/2026). Tác giả: Phạm Lê Hoàng Anh (24TX810002). Giảng viên hướng dẫn: ThS. Nguyễn Thanh Nhã.

Bộ dữ liệu để chạy hai notebook của kho https://github.com/hoanganh-net/KLTN-IsolationForest-Suricata. Notebook 1 tự tải về `data/`; tải tay thì đặt cả thư mục vào `data/` của kho.

| Tệp | Dùng cho | Kích thước |
|---|---|---|
| `flow_normal.csv`, `flow_test.csv` | Behavior-IF, huấn luyện và kiểm thử | 583 MB, 482 MB |
| `flow_runs.csv` | Nhãn lượt tấn công của tập kiểm thử Behavior-IF | 0,1 MB |
| `flow_normal_tre.csv.gz`, `flow_test_tre.csv.gz` | Thời điểm engine nhận từng luồng | 64 MB, 45 MB |
| `web_get_train.csv`, `web_get_test.csv` | Web-App IF, GET | 12 MB, 8,5 MB |
| `web_post_train.csv`, `web_post_test.csv` | Web-App IF, POST | 22 MB, 22 MB |
| `DATASET_CARD.md` | Nguồn gốc, cột, nhãn, cách chia tập, giới hạn | |
| `SHA256SUMS.txt` | Mã băm để kiểm tra sau khi tải | |

Kiểm tra mã băm: `sha256sum -c SHA256SUMS.txt --ignore-missing` (Linux) hoặc `certutil -hashfile <tệp> SHA256` (Windows).

Bộ dữ liệu chỉ phục vụ đánh giá khóa luận, không dùng cho mục đích thương mại. Các dòng lấy từ HTTP Dataset CSIC 2010, ECML/PKDD 2007 và CTU-13 thuộc về nhóm tác giả gốc; nguồn ghi trong `DATASET_CARD.md`.
