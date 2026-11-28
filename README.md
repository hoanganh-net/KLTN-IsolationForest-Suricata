# Isolation Forest phát hiện bất thường từ sự kiện của Suricata

Mã nguồn khóa luận tốt nghiệp **"Nghiên cứu ứng dụng thuật toán Isolation Forest trong phát hiện bất thường từ sự kiện an ninh mạng của Suricata"**.

- Sinh viên: Phạm Lê Hoàng Anh (24TX810002)
- Giảng viên hướng dẫn: ThS. Nguyễn Thanh Nhã

Đề tài xây dựng nhánh phát hiện bất thường chạy song song với nhánh chữ ký của Suricata, gồm hai mô-đun Isolation Forest học không giám sát trên nhật ký `eve.json`. Cả hai chỉ học trên lưu lượng hợp lệ, không cần nhãn tấn công hay chữ ký cho từng biến thể:

- **Behavior-IF** — bản ghi `flow`, đơn vị phân tích là cặp máy trong cửa sổ 30 giây (bước trượt 15 giây), chấm lại khi cửa sổ còn mở để báo sớm. Hai tham chiếu bình thường theo bên khởi tạo: chiều ra (máy nạn nhân khởi tạo) 7 đặc trưng cho dò quét, exfiltration, tải công cụ, dò sang vùng quản trị; chiều vào (bên ngoài khởi tạo) 5 đặc trưng cho dò quét, brute-force, flooding.
- **Web-App IF** — bản ghi `http` và thân POST, đơn vị phân tích là giá trị tham số. Gồm Web-Query IF (tham số truy vấn, trường ngắn) và Web-Body IF (văn bản tự do của thân POST), nhắm vào SQL Injection, XSS, command injection và path traversal.

Cảnh báo được đẩy vào Wazuh, phân mức theo bộ rule riêng, gửi Telegram kèm diễn giải và kỹ thuật MITRE ATT&CK, chặn nguồn qua Active Response tại Suricata_IPS.

![Sơ đồ hệ thống mạng thực nghiệm](docs/so_do_mang.png)

*Hạ tầng trên EVE-NG: vùng tấn công, vùng nạn nhân (VLAN 10) và vùng quản trị (VLAN 20). Suricata_IPS đặt nội tuyến, Suricata_IDS nhận bản sao qua SPAN và chạy `anomaly.py`.*

## Mô hình

Isolation Forest (Liu, Ting và Zhou, 2008) cô lập một điểm bằng các lần chia ngẫu nhiên: điểm bất thường ít và khác biệt nên bị tách riêng sau ít lần chia hơn. Số lần chia trung bình trên nhiều cây được quy về điểm bất thường trong khoảng 0–1. Thuật toán không tính khoảng cách hay mật độ nên chi phí chấm mỗi mẫu chỉ phụ thuộc số cây và độ sâu cây, đủ nhẹ để chấm trực tuyến luồng sự kiện của Suricata. Nó cũng không giả định phân phối cho các đặc trưng vốn có phân bố lệch. Đó là lý do đề tài chọn Isolation Forest thay cho Mahalanobis, One-Class SVM hay LOF.

| Mô hình | Mẫu đưa vào rừng | Đặc trưng | Mẫu con |
|---|---|---|---|
| Behavior-IF, chiều ra | Cặp máy trong cửa sổ 30 giây | 7 | 65.536 |
| Behavior-IF, chiều vào | Cặp máy trong cửa sổ 30 giây | 5 | 1.024 |
| Web-Query IF | Giá trị truy vấn, trường ngắn của thân POST | 12 | 1.024 |
| Web-Body IF | Văn bản tự do của thân POST | 11 | 1.024 |

Cả bốn rừng dùng 300 cây và seed cố định. Rừng chiều ra của Behavior-IF dùng mẫu con 65.536 vì ngưỡng của nó nằm ở phân vị 99,95% của điểm huấn luyện. Ngưỡng mỗi mô hình là phân vị `1 − SCORE_Q` của điểm trên tập huấn luyện, chọn trên tập kiểm định trước khi chấm tập kiểm thử. Chiều ra của Behavior-IF lấy nấc lớn nhất của lưới còn giữ không quá một cảnh báo nhầm mỗi giờ; hai mô hình web lấy nấc có FPR không quá 0,2%. Chiều vào tách hẳn khỏi lưu lượng nền nên không theo lưới mà lấy ngưỡng tới hạn là điểm bất thường cao nhất trong các cửa sổ bình thường của tập kiểm định, mức nhạy nhất mà vẫn không sinh cảnh báo nhầm. Mỗi cảnh báo kèm tối đa ba đặc trưng lệch nhiều nhất theo `z = (x − median)/(1,4826 × MAD)` để diễn giải, không tham gia tính điểm.

`anomaly.py` chấm trực tuyến bằng `sklearn.ensemble.IsolationForest`; `isolationforest.py` cài lại thuật toán bằng NumPy để kiểm chứng. Hai bản dùng bộ sinh số ngẫu nhiên khác nhau nên so thứ hạng điểm thay vì đòi điểm trùng: tương quan Spearman 0,9961 (chiều ra), 0,8731 (chiều vào), 0,9770 (Web-Query IF), 0,9896 (Web-Body IF) và cho cùng quyết định trên 99,75% request GET, 99,37% request POST tại ngưỡng vận hành.

## Kết quả trên tập kiểm thử

Mô hình chỉ học trên dữ liệu hợp lệ do đề tài tạo, tập kiểm thử chỉ dùng để chấm tại ngưỡng đã chốt. Bộ đặc trưng và cửa sổ của Behavior-IF được chốt sau khi xem kết quả trên tập này nên số liệu có thể lạc quan hơn thực tế. Thực nghiệm trực tiếp ở dưới là phép kiểm độc lập hơn.

### Behavior-IF

| Chỉ số | Chiều ra | Chiều vào |
|---|---|---|
| Cảnh báo nhầm mỗi giờ (kiểm định / kiểm thử) | 0,76 / 0,71 | 0 / 0 |
| FPR trên cửa sổ bình thường (kiểm thử) | 0,117% | 0% |
| Lượt, phiên tấn công phát hiện | 413 / 413 | 5 / 5 |

Behavior-IF phát hiện toàn bộ 418 lượt và phiên tấn công, recall theo cửa sổ 100%. Nhờ chấm khi cửa sổ còn mở, trung vị độ trễ các hành vi là 6–114 giây, so với 141–418 giây nếu chỉ chấm lúc cửa sổ đóng. Phần lớn độ trễ là thời gian chờ Suricata ghi bản ghi flow.

![Recall của Behavior-IF theo hành vi](docs/behavior_if_recall.png)

### Web-App IF

| Chỉ số | GET | POST |
|---|---|---|
| Recall trên tập kiểm thử (bốn loại) | 98,12% | 89,29% |
| Recall riêng SQL Injection và XSS | 99,49% | 95,95% |
| FPR trên request của script duyệt web | 0% | 0% |
| FPR chung trên tập kiểm thử | 0,426% | 0,509% |

SQL Injection và XSS được phát hiện gần như toàn bộ. Command injection và path traversal là điểm yếu, nhất là trong văn bản tự do, vì payload thường ngắn và ít ký tự cú pháp. FPR theo giá trị của Web-Body IF (0,317%) còn vượt mục tiêu 0,2%.

![Recall của Web-App IF với SQL Injection và XSS](docs/web_app_if_recall_sqli_xss.png)
![Recall của Web-App IF với command injection và path traversal](docs/web_app_if_recall_cmdi_pt.png)

## Thực nghiệm trên hệ thống triển khai

Các kịch bản chạy trực tiếp trên hạ tầng khi hai mô-đun đã triển khai, trên nền lưu lượng hợp lệ. Chuỗi xử lý chạy thông: `anomaly.py` gắn cờ, Wazuh phân mức, gửi thẻ Telegram, Active Response chặn nguồn trên Suricata_IPS rồi tự gỡ sau 15 giây.

**Behavior-IF** — năm lượt, báo sau 8–26 giây kể từ luồng đầu tiên của cửa sổ:

| Kịch bản | Tham chiếu | Điểm | Rule Wazuh | Chặn nguồn | Phát hiện |
|---|---|---|---|---|---|
| Dò quét cổng và dịch vụ (từ ngoài) | Chiều vào | 0,786 | 100308 (mức 12) | Không | 8 giây |
| Brute-force SSH | Chiều vào, nhãn brute | 0,672 | 100309 (mức 12) | Có | 26 giây |
| Flooding dịch vụ | Chiều vào, nhãn flood | 0,753 | 100309 (mức 12) | Có | 15 giây |
| Dò quét vùng quản trị (từ máy nạn nhân) | Chiều ra | 0,801 | 100308 (mức 12) | Không | 8 giây |
| Exfiltration | Chiều ra | 0,825 | 100308 (mức 12) | Không | 25 giây |

**Web-App IF** — sáu lượt, gắn cờ ngay từ một request, trong vòng 5 giây:

| Kịch bản | Mô hình | Điểm | Rule Wazuh | Phát hiện |
|---|---|---|---|---|
| SQL Injection | Web-Query IF | 0,766 | 100305 (mức 12) | 4 giây |
| SQL Injection (trường dài) | Web-Body IF | 0,660 | 100306 (mức 10) | 5 giây |
| XSS lưu trữ | Web-Body IF | 0,713 | 100305 (mức 12) | dưới 1 giây |
| XSS phản chiếu | Web-Query IF, kiểm tra miền | 1,000 | 100305 (mức 12) | 1 giây |
| Command injection | Web-Query IF | 0,731 | 100305 (mức 12) | 2 giây |
| Path traversal | Web-Query IF | 0,760 | 100305 (mức 12) | 3 giây |

Payload command injection tối giản (`127.0.0.1; id`) nằm dưới ngưỡng và bị bỏ sót, đúng điểm yếu đã thấy trên tập kiểm thử.

**Khai thác lỗ hổng thật** — dùng lỗ hổng có mã CVE để kiểm cả hai mô-đun và đối chiếu với nhánh chữ ký:

| Lỗ hổng | Web-App IF | Behavior-IF | Nhánh chữ ký | Phát hiện |
|---|---|---|---|---|
| CVE-2025-55182 (React2Shell, RCE) | Web-Query IF; 0,871 | Chiều ra; 0,730 | Có (rule 100221) | 2 giây |
| CVE-2026-42271 (LiteLLM, OS cmd injection) | Web-Query IF, kiểm tra miền; 1,000 | Chiều vào; 0,665 | Không | 1 giây |
| CVE-2026-64638 (WordPress, reflected XSS) | Web-Query IF, kiểm tra miền; 1,000 | Không tham gia | Có (rule 100290) | 1 giây |
| CVE-2026-119347 (Next.js, bypass SVG) | Không | Không tham gia | Không | Không phát hiện |

Nhánh bất thường gắn cờ ba lượt React2Shell, LiteLLM và WordPress, trong đó hai lượt nhờ bước kiểm tra miền. Lượt LiteLLM chưa có rule chữ ký nên chỉ nhánh bất thường bắt được. Lượt Next.js không mô-đun nào gắn cờ vì payload nằm ở tham số `url` giống một request ảnh bình thường, cho thấy giới hạn của hướng dựa trên nội dung tham số.

Mức tài nguyên của `anomaly.py` thấp: trung bình 7,6% một lõi CPU và 281 MB RAM khi chỉ có lưu lượng nền (cao nhất 29,6%), lượt flooding đẩy CPU lên 20,6% trong khoảng 30 giây và tăng RAM thêm 24 MB.

![Mẫu thẻ cảnh báo bất thường gửi qua Telegram](docs/the_canh_bao_telegram.png)

*Thẻ mức 15 khi chạy SQL Injection vào DVWA, dòng cuối báo nguồn đã bị chặn tạm thời.*

## Xử lý cảnh báo trên Wazuh

Mỗi cảnh báo được ghi ở mức 10, nâng lên mức 12 khi điểm cao. Cảnh báo Behavior-IF đi nhánh riêng: 100307 (mức 10), 100308 (mức 12, điểm cao), 100309 (mức 12, nhãn brute hoặc flood). Một nguồn có từ 5 cảnh báo trong 300 giây lên mức 13 (100311), từ 10 cảnh báo trong 600 giây lên mức 15 (100312). Active Response chặn IP nguồn tại Suricata_IPS trong 15 giây theo hai đường: rule 100312 với nguồn tái diễn và rule 100309 với nhãn brute hoặc flood; dò quét chỉ được cảnh báo. Chi tiết bộ rule và cách cài trong [`wazuh/README_wazuh.md`](wazuh/README_wazuh.md).

## Chạy lại

Môi trường: Python 3.13. Ô đầu mỗi notebook ghim đúng phiên bản dùng khi chốt số liệu (numpy 2.5.3, scikit-learn 1.9.1, pandas 3.0.5); khác phiên bản thì cây có thể khác đôi chút.

```
python -m venv .venv
.venv\Scripts\pip install jupyter
.venv\Scripts\jupyter nbconvert --to notebook --execute --inplace 1_KLTN_BehaviorIF.ipynb
.venv\Scripts\jupyter nbconvert --to notebook --execute --inplace 2_KLTN_WebAppIF.ipynb
```

Chạy theo số trong tên tệp: `1_KLTN_BehaviorIF.ipynb` trước vì notebook này tải cả bộ dữ liệu về `data/`, rồi `2_KLTN_WebAppIF.ipynb` chỉ đọc `data/`. Cả hai cần `behavior_features.py`, `web_features.py` và `isolationforest.py` cùng thư mục. Notebook 1 xuất `net_if_model.joblib`, notebook 2 xuất `web_app_if_model.joblib`. Chương trình trong `suricata/anomaly/` nạp hai tệp này khi chạy trực tuyến.

## Cấu trúc kho

| Thư mục | Nội dung |
|---|---|
| (gốc) | Hai notebook huấn luyện; `behavior_features.py`, `web_features.py` (đặc trưng, tách đơn vị, huấn luyện, chấm điểm, chọn ngưỡng của từng mô-đun); `isolationforest.py` (Isolation Forest tự cài bằng NumPy) |
| `suricata/anomaly/` | Chương trình trực tuyến trên Suricata_IDS: `anomaly.py` (điểm vào), `common.py`, `behavior.py`, `web.py`, `whitelist.txt` |
| `suricata/` | Rule thu thân POST, cấu hình eve-log và timeout luồng của Suricata_IDS |
| `wazuh/` | Bộ rule Wazuh, script thông báo Telegram, script Active Response, dịch vụ systemd |
| `docs/` | Hình dùng trong README và hình kết quả do hai notebook ghi ra |
| `data/` | Đặt bộ dữ liệu vào đây (không đi kèm kho, xem `data/README.md`) |
