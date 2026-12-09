# Isolation Forest phát hiện bất thường từ sự kiện của Suricata

Mã nguồn khóa luận *Nghiên cứu ứng dụng thuật toán Isolation Forest trong phát hiện bất thường từ sự kiện an ninh mạng của Suricata*. Sinh viên: Phạm Lê Hoàng Anh (24TX810002). Giảng viên hướng dẫn: ThS. Nguyễn Thanh Nhã.

Nhánh phát hiện bất thường chạy song song với nhánh chữ ký của Suricata trên cùng `eve.json`. Hai mô-đun Isolation Forest học trên lưu lượng bình thường, chấm điểm trực tuyến và đẩy cảnh báo vào Wazuh để phân mức, gửi Telegram và chặn nguồn bằng Active Response.

| Mô-đun | Bản ghi `eve.json` | Đơn vị chấm | Mô hình |
|---|---|---|---|
| Behavior-IF | `flow` | cặp máy trong cửa sổ 30 giây | tham chiếu chiều ra (7 đặc trưng), tham chiếu chiều vào (5 đặc trưng) |
| Web-App IF | `http`, `alert` của rule thu thân POST | giá trị tham số | Web-Query IF (12 đặc trưng), Web-Body IF (11 đặc trưng) |

![Luồng dữ liệu của nhánh phát hiện bất thường](docs/luong_du_lieu.png)

![Sơ đồ hệ thống mạng thực nghiệm](docs/so_do_mang.png)

## Kết quả

| | Behavior-IF | Web-App IF |
|---|---|---|
| Phát hiện | 418/418 lượt và phiên tấn công | recall 98,12% (GET), 92,56% (POST) |
| Báo nhầm | chiều ra 0,117% theo cửa sổ, 0,74 cảnh báo nhầm mỗi giờ; chiều vào 0% | 0,115% theo giá trị (Web-Query IF), 0,317% (Web-Body IF) |
| Độ trễ phát hiện | trung vị 6 đến 114 giây | |

Số liệu trên tập kiểm thử của bộ dữ liệu, lấy từ output hai notebook; hình kết quả nằm trong `docs/`. Trên Suricata_IDS, `anomaly.py` dùng trung bình 1,5% một lõi CPU với lưu lượng nền, cao nhất 12,2% khi bị flooding, RAM 351-359 MB.

## Chạy lại

```
python -m venv .venv
.venv\Scripts\pip install jupyter
.venv\Scripts\jupyter nbconvert --to notebook --execute --inplace 1_KLTN_BehaviorIF.ipynb
.venv\Scripts\jupyter nbconvert --to notebook --execute --inplace 2_KLTN_WebAppIF.ipynb
```

Python 3.13; ô đầu mỗi notebook cài đúng phiên bản thư viện đã dùng. Notebook 1 tải bộ dữ liệu về `data/` (xem [`data/README.md`](data/README.md)). Hai notebook xuất `net_if_model.joblib` và `web_app_if_model.joblib`; bộ dữ liệu và hai tệp này không đi kèm kho.

## Triển khai

Chép `suricata/anomaly/` và hai tệp joblib lên Suricata_IDS, cài rule, integration và Active Response trên Wazuh theo [`wazuh/README_wazuh.md`](wazuh/README_wazuh.md).

## Kiểm thử

```
pip install -r requirements-dev.txt
ruff check .
pytest --cov --cov-report=term
```

Các phép thử trong `tests/` chạy trên dữ liệu tự sinh. GitHub Actions chạy ruff, pytest và gitleaks mỗi lần push.

## Cấu trúc kho

| Đường dẫn | Nội dung |
|---|---|
| `1_KLTN_BehaviorIF.ipynb`, `2_KLTN_WebAppIF.ipynb` | Huấn luyện, chọn ngưỡng, đánh giá, xuất mô hình |
| `behavior_features.py`, `web_features.py` | Hàm tính đặc trưng, huấn luyện, chấm điểm, chọn ngưỡng cho notebook |
| `isolationforest.py` | Isolation Forest cài bằng NumPy để đối chiếu với scikit-learn |
| `suricata/anomaly/` | Chương trình trực tuyến `anomaly.py` và các module của nó |
| `suricata/` | Rule thu thân POST, cấu hình `eve-log` và `flow-timeouts` |
| `wazuh/` | Rule, integration Telegram, Active Response `suricata-drop`, dịch vụ `anomaly-ids` |
| `tests/`, `.github/workflows/ci.yml` | Kiểm thử tự động và pipeline CI |
| `docs/`, `data/` | Hình, chỗ đặt bộ dữ liệu |
