# Isolation Forest phát hiện bất thường từ sự kiện của Suricata

Mã nguồn khóa luận *Nghiên cứu ứng dụng thuật toán Isolation Forest trong phát hiện bất thường từ sự kiện an ninh mạng của Suricata*. Sinh viên: Phạm Lê Hoàng Anh (24TX810002). Giảng viên hướng dẫn: ThS. Nguyễn Thanh Nhã.

Kho gồm hai notebook huấn luyện và đánh giá, chương trình phát hiện trực tuyến `anomaly.py` chạy trên Suricata_IDS, bộ rule và Active Response cho Wazuh, kiểm thử tự động và pipeline CI. Bộ dữ liệu chia sẻ riêng trên Google Drive, notebook 1 tự tải về `data/` (xem [Bộ dữ liệu](#bộ-dữ-liệu)).

**Mục lục:** [Tính cấp thiết](#tính-cấp-thiết) · [Kiến trúc](#kiến-trúc-tổng-thể) · [Hạ tầng](#hạ-tầng-triển-khai) · [Isolation Forest](#nguyên-lý-isolation-forest) · [Behavior-IF](#đặc-trưng-của-behavior-if) · [Web-App IF](#đặc-trưng-của-web-app-if) · [Ngưỡng](#ngưỡng) · [Diễn giải](#diễn-giải-cảnh-báo-bằng-robust-z-score) · [Wazuh](#tích-hợp-wazuh) · [Kết quả](#kết-quả-trên-tập-kiểm-thử) · [Chạy trực tiếp](#chạy-trực-tiếp-trên-hệ-thống-đã-triển-khai) · [Kết luận](#kết-luận-và-hướng-phát-triển) · [Dữ liệu](#bộ-dữ-liệu) · [Chạy lại](#chạy-lại-notebook) · [Triển khai](#triển-khai) · [Kiểm thử](#kiểm-thử) · [Cấu trúc kho](#cấu-trúc-kho)

## Tính cấp thiết

- Theo Verizon 2026 Data Breach Investigations Report, khai thác lỗ hổng là đường xâm nhập ban đầu của **31%** vụ vi phạm.
- Khảo sát năm 2025 của Hiệp hội An ninh mạng Quốc gia ghi nhận **52,3%** cơ quan, doanh nghiệp Việt Nam được khảo sát chịu tổn hại.
- Phát hiện theo chữ ký chỉ bắt mẫu đã có rule, bỏ sót kỹ thuật mới và biến thể, và phụ thuộc tốc độ cập nhật rule.

Đề tài thêm một **nhánh phát hiện bất thường bằng Isolation Forest**, chạy song song nhánh chữ ký của Suricata trên cùng `eve.json`, gồm hai mô-đun:

| Mô-đun | Bản ghi `eve.json` | Đơn vị chấm | Mô hình |
|---|---|---|---|
| Behavior-IF | `flow` | cặp máy trong cửa sổ 30 giây | chiều ra (7 đặc trưng), chiều vào (5 đặc trưng) |
| Web-App IF | `http`, `alert` của rule thu thân POST | giá trị tham số | Web-Query IF (12 đặc trưng), Web-Body IF (11 đặc trưng) |

## Kiến trúc tổng thể

![Luồng dữ liệu của nhánh phát hiện bất thường](docs/luong_du_lieu.png)

- **Huấn luyện ngoại tuyến:** dữ liệu thu trên lab, trích từ `eve.json` thành CSV. Hai notebook trích chọn đặc trưng, huấn luyện, chọn ngưỡng và xuất `net_if_model.joblib`, `web_app_if_model.joblib` (mô hình kèm ngưỡng).
- **Phát hiện trực tuyến:** Suricata_IDS nhận bản sao lưu lượng qua cổng SPAN và ghi `eve.json`. `anomaly.py` đưa bản ghi `flow` vào Behavior-IF, bản ghi `http` và POST body (lấy từ `alert` của rule thu thập, vì bản ghi `http` không chứa thân request) vào Web-App IF. Mỗi cảnh báo ghi vào `anomaly_alerts.jsonl` kèm điểm, mức và 3 đặc trưng lệch nhất.
- **Phản ứng:** agent Wazuh gửi cảnh báo về Wazuh Manager để phân mức, gửi thẻ Telegram (diễn giải, gợi ý ATT&CK) và gọi Active Response `suricata-drop` chặn IP nguồn trên Suricata_IPS.
- Nhánh chữ ký (rule ET Open) vẫn chạy song song và không thay đổi.

Cần cả hai mô-đun vì 97,2% luồng chiều ra dùng cổng 443: nội dung đã mã hóa, nhưng bản ghi `flow` vẫn cho thấy khối lượng và nhịp kết nối.

## Hạ tầng triển khai

![Sơ đồ hệ thống mạng thực nghiệm](docs/so_do_mang.png)

Hạ tầng dựng trên EVE-NG, chia ba vùng:

| Vùng | Dải địa chỉ | Thành phần |
|---|---|---|
| Vùng tấn công | 172.16.99.0/24 | máy Kali |
| Vùng nạn nhân (VLAN 10) | 192.168.10.0/24 | máy cần bảo vệ (WordPress, DVWA, SSH), máy tạo lưu lượng nền |
| Vùng quản trị (VLAN 20) | 192.168.20.0/24 | Suricata và Wazuh |

Suricata_IPS nằm trên đường truyền để chặn; Suricata_IDS nhận bản sao lưu lượng để phân tích nên nhánh phát hiện không làm chậm đường truyền.

## Nguyên lý Isolation Forest

![Minh họa cây cô lập](docs/isolation_forest.png)

- **Phân hoạch ngẫu nhiên:** mỗi nút chọn ngẫu nhiên một đặc trưng và một giá trị chia.
- **Bất thường bị tách sớm:** điểm ít và khác biệt có độ dài đường đi h(x) ngắn. Hình trên là cây dựng trên ψ = 45 mẫu, mẫu bất thường bị tách sau 2 lần chia.
- **Điểm trên cả rừng:** s(x, ψ) = 2^(−E(h(x)) / c(ψ)), gần 1 là bất thường.
- **Chỉ cần dữ liệu bình thường** để huấn luyện, chấm điểm nhanh nên hợp để chạy trực tuyến.

Đề tài dùng 300 cây mỗi rừng, mẫu con 1.024, riêng Behavior-IF chiều ra 65.536 vì ngưỡng nằm ở phân vị rất cao. `isolationforest.py` là bản cài bằng NumPy để đối chiếu với scikit-learn; `anomaly.py` dùng bản scikit-learn.

## Đặc trưng của Behavior-IF

Bản ghi `flow` được lọc theo vùng (chiều ra, chiều vào), gộp theo cặp máy trong cửa sổ 30 giây, bước 15 giây, và **chấm lại mỗi 10 giây khi cửa sổ còn mở** để phát hiện sớm. Mỗi lần chấm cho điểm IF và 3 đặc trưng lệch nhất.

| Đặc trưng | Tính từ các luồng trong cửa sổ | Ra | Vào |
|---|---|---|---|
| `sqrt_mb_out` | √(Σ bytes_toserver / 10⁶) | ✓ | - |
| `sqrt_mb_in` | √(Σ bytes_toclient / 10⁶) | ✓ | - |
| `log_throughput` | ln(1 + Σ byte hai chiều / Σ (end − start)) | ✓ | ✓ |
| `log_peak_cpm` | ln(1 + số luồng bắt đầu nhiều nhất trong 60 s) | ✓ | ✓ |
| `frac_incomplete` | tỷ lệ luồng có tcp.state là syn_sent, syn_recv | ✓ | ✓ |
| `log_n_ports` | ln(1 + số dest_port khác nhau) | ✓ | ✓ |
| `svc_rarity` | độ hiếm của khóa chiều · vùng · proto · dest_port trong dữ liệu huấn luyện | ✓ | ✓ |

Ví dụ: luồng 1/6 của lượt exfiltration A-009 trong tập kiểm thử, Victim A gửi 5,68 MB ra vùng tấn công qua cổng 9090. Cửa sổ chỉ chứa luồng này có `sqrt_mb_out` = 2,38 và `svc_rarity` = 6,36 (mức hiếm tối đa, vì khóa chiều ra · vùng ngoài · TCP · 9090 không có trong 2.309.174 luồng huấn luyện), điểm **0,826 > ngưỡng 0,6975** (High).

## Đặc trưng của Web-App IF

Query string lấy từ bản ghi `http`, POST body lấy từ `alert`. Mỗi tham số được tách, giải mã tối đa 2 lớp, định tuyến theo tên trường và chấm riêng: giá trị ngắn vào **Web-Query IF** (12 đặc trưng), văn bản tự do như `comment` vào **Web-Body IF** (11 đặc trưng, không có `n_slash`). Chấm theo giá trị để tham số hợp lệ không làm loãng tham số chứa payload.

| Đặc trưng | Cách tính | Dấu hiệu, loại tấn công liên quan |
|---|---|---|
| `log_len` | ln(1 + độ dài chuỗi) | độ dài giá trị |
| `r_nonalnum` | tỷ lệ ký tự không phải chữ hoặc số | mật độ ký tự cú pháp |
| `r_digit` | tỷ lệ chữ số | phân biệt mã số và văn bản |
| `r_upper` | tỷ lệ chữ hoa | đặc điểm viết hoa |
| `entropy` | entropy Shannon theo tần suất ký tự | mức độ phân bố ký tự |
| `n_squote` | số dấu nháy đơn | thoát chuỗi (SQL Injection) |
| `n_dquote` | số dấu nháy kép | cú pháp trong chuỗi hoặc thuộc tính |
| `n_paren` | số dấu ngoặc tròn | biểu thức, lời gọi hàm (SQL Injection, XSS) |
| `n_punct_inj` | số ký tự ``; \| & ` $ \ { }`` | nối lệnh, chèn mã (command injection) |
| `n_kw` | số lần khớp 26 từ khóa và mẫu `--`, `/*`, `../`, `<` | từ khóa SQL, thẻ và hàm JavaScript, đường dẫn hệ thống |
| `max_run_sym` | cụm ký tự không phải chữ, số dài nhất | cụm ký tự cú pháp liên tục |
| `n_slash` | số dấu `/` và `\` | đường dẫn tệp (path traversal); chỉ Web-Query IF |

**Kiểm tra miền** (chỉ Web-Query IF, trước rừng): `n_angle` (`<`, `>`) và `n_pct` (`%xx` còn sót sau giải mã) bằng 0 trên mọi giá trị ngắn huấn luyện, nên giá trị ngắn chứa hai loại ký tự này nằm ngoài miền và nhận điểm 1,000.

Ví dụ: lượt SQL Injection vào DVWA, `GET /DVWA/vulnerabilities/sqli/?id=1%27+OR+%271%27%3D%271&Submit=Submit`. Giá trị `id = 1' OR '1'='1` đạt **0,766 > ngưỡng 0,6785** (High), `Submit = Submit` chỉ 0,462.

## Ngưỡng

Ngưỡng của mỗi rừng là **phân vị (1 − SCORE_Q) của điểm trên tập huấn luyện**. SCORE_Q chọn trên tập kiểm định theo quy tắc đặt trước, ngưỡng chốt trước khi chấm tập kiểm thử. Mọi rừng: 300 cây, seed cố định, chia theo thời gian 70% huấn luyện, 30% kiểm định.

| Mô hình | Quy tắc chọn ngưỡng (tập kiểm định) | Ngưỡng triển khai |
|---|---|---|
| Behavior-IF chiều ra | nấc lớn nhất của lưới 8 nấc có ≤ 1 cảnh báo nhầm mỗi giờ (0,78) | 0,6975 |
| Behavior-IF chiều vào | ngưỡng tới hạn: điểm cao nhất của cửa sổ bình thường | 0,5795 |
| Web-Query IF | nấc lớn nhất của lưới 12 nấc có FPR ≤ 0,2% (0,169%) | 0,6785 |
| Web-Body IF | như trên, FPR kiểm định 0,120% | 0,6466 |

![Phân bố điểm của Web-App IF với SQL Injection và XSS](docs/web_app_if_phan_bo_sqli_xss.png)

Ngưỡng triển khai theo bản scikit-learn mà `anomaly.py` dùng. Số liệu Web-App IF trên tập kiểm định và tập kiểm thử (cả hình trên) tính trên bản tự cài, ngưỡng 0,6764 và 0,6508; hai bản lệch nhau không quá 0,8 điểm phần trăm.

## Diễn giải cảnh báo bằng robust z-score

Isolation Forest quyết định mẫu nào bất thường. Sau đó, với mẫu đã vượt ngưỡng, lớp diễn giải tính cho từng đặc trưng:

```
z = (x − trung vị) / (1,4826 × MAD)
```

- Trung vị và MAD (độ lệch tuyệt đối trung vị) tính trên tập huấn luyện, ít bị giá trị cực trị kéo lệch hơn trung bình và độ lệch chuẩn. Hệ số 1,4826 đưa MAD về cùng thang với độ lệch chuẩn; đặc trưng có MAD = 0 dùng độ lệch chuẩn.
- |z| giới hạn ở 50; các đặc trưng có |z| > 1 xếp theo mức lệch, ghi tối đa 3 đặc trưng vào cảnh báo và thẻ Telegram. Behavior-IF chỉ xét đặc trưng của chiều đang chấm.
- z-score chỉ hỗ trợ điều tra, **không tham gia tính điểm hay quyết định bất thường**.

Với `id = 1' OR '1'='1`: `n_squote` = 4 (z +50,0, chạm trần), `n_kw` = 1 (z +21,3), `r_nonalnum` = 0,58 (z +9,8): dấu nháy đơn, từ khóa SQL và mật độ ký tự cú pháp đều lệch xa giá trị hợp lệ, khớp với SQL Injection.

## Tích hợp Wazuh

![Luồng cảnh báo qua Wazuh](docs/luong_canh_bao.png)

| Mức | Rule | Điều kiện | Xử lý |
|---|---|---|---|
| 10 | 100302, 100303, 100307 | cảnh báo bất thường (web giá trị ngắn, web văn bản tự do, Behavior-IF) | gửi thẻ Telegram |
| 12 | 100304, 100308 | điểm cao (High) | nâng mức, gửi thẻ |
| 12 | 100310 | tín hiệu chặn của `anomaly.py`, sự cố có thông tin mới | chặn nguồn, gửi thẻ |
| 12 | 100309 | nguồn còn tấn công | chặn lại, không gửi thêm thẻ |

Tín hiệu chặn do `anomaly.py` quyết định: Behavior-IF khi cửa sổ mang loại dò đăng nhập hoặc làm ngập ở mức tin cậy cao và bên khởi tạo ở vùng ngoài; Web-App IF khi một nguồn ở vùng ngoài có từ 10 giá trị bị gắn cờ trong 10 phút trên cùng máy chủ web (một request lẻ chỉ sinh cảnh báo); dò quét chỉ cảnh báo. Active Response `suricata-drop` thêm rule drop vào tệp rule tùy chỉnh của Suricata_IPS rồi nạp lại rule, tự gỡ sau 15 giây; rule iptables của `firewall-drop` mặc định không có tác dụng vì Suricata_IPS chuyển gói giữa hai giao diện AF_PACKET. Loại tấn công và kỹ thuật ATT&CK trên thẻ là gợi ý, kèm bằng chứng và mức tin cậy.

## Kết quả trên tập kiểm thử

### Behavior-IF

| Chỉ số | Kết quả |
|---|---|
| Phát hiện | **418/418** lượt và phiên tấn công |
| Cảnh báo nhầm, chiều ra | **0,74** mỗi giờ (FPR 0,117% theo cửa sổ) |
| Cảnh báo nhầm, chiều vào | **0** trên 17.507 cửa sổ |
| Precision theo cửa sổ | **85,33%** |
| Độ trễ phát hiện (trung vị) | **6 đến 114 giây**, thay vì 141 đến 418 giây nếu chỉ chấm lúc cửa sổ đóng |

Precision thấp hơn recall vì cửa sổ tấn công chỉ chiếm 0,65% số cửa sổ (base-rate fallacy). Chấm lại khi cửa sổ còn mở rút độ trễ của flooding từ 418 giây xuống 6 giây.

![Recall của Behavior-IF theo hành vi](docs/behavior_if_recall.png)

### Web-App IF

| Chỉ số | GET | POST |
|---|---|---|
| Recall | **98,12%** | **92,56%** |
| Recall SQL Injection và XSS | 99,49% | 97,67% |

| Loại tấn công | Recall GET | Recall POST |
|---|---|---|
| SQL Injection | 99,12% | 96,81% |
| XSS | 99,95% | 98,65% |
| Command injection | 94,41% | 87,62% |
| Path traversal | 92,55% | 72,29% |

FPR theo giá trị: **0,115%** (Web-Query IF), **0,317%** (Web-Body IF); theo request: 0,426% (GET), 0,509% (POST), vì một request có thể chứa nhiều giá trị. Request của script tự động không bị gắn cờ; báo nhầm nằm ở nguồn tổng hợp và CSIC 2010. Path traversal trên POST thấp nhất vì khi nằm trong văn bản tự do, điểm Web-Body IF của loại này sát ngưỡng.

![Recall của Web-App IF với SQL Injection và XSS](docs/web_app_if_recall_sqli_xss.png)

![Recall của Web-App IF với command injection và path traversal](docs/web_app_if_recall_cmdi_pt.png)

Số liệu trên lấy từ output hai notebook; các hình nằm trong `docs/`.

## Chạy trực tiếp trên hệ thống đã triển khai

| | Kết quả |
|---|---|
| Behavior-IF | **5/5** lượt bị gắn cờ sau 5 đến 31 giây; brute-force và flooding bị chặn tự động |
| Web-App IF | **6/6** lượt bị gắn cờ sau 0,3 đến 3,6 giây kể từ lúc Suricata ghi nhận request |
| Tài nguyên `anomaly.py` | trung bình **1,5%** một lõi CPU, RAM 351–359 MB khi chỉ có lưu lượng nền; cao nhất 12,2% khi flooding |

Năm lỗ hổng có mã CVE (✓ gắn cờ, ✗ không; ra, vào: chiều kết nối; ô trống: không tham gia):

| Lỗ hổng | Web-App IF | Behavior-IF | Chữ ký |
|---|---|---|---|
| React2Shell | ✓ | ✓ ra | ✓ |
| LiteLLM | ✓ | ✓ ra, vào | ✗ |
| WordPress | ✓ | | ✓ |
| Craft CMS | ✓ | ✓ vào | ✗ |
| Next.js | ✗ | | ✗ |

LiteLLM và Craft CMS chưa có rule chữ ký: chỉ nhánh bất thường phát hiện. Next.js không có cảnh báo ở cả hai nhánh vì tệp SVG khai thác do máy chủ tự nạp, không nằm trong giá trị tham số.

## Kết luận và hướng phát triển

**Bổ sung hai khoảng trống:**

- **Công cụ:** nhánh phát hiện bất thường chạy song song nhánh chữ ký trên cùng `eve.json`, dùng chung Wazuh để phân mức, thông báo và chặn.
- **Thuật toán:** điểm Isolation Forest kèm diễn giải: loại hành vi, đặc trưng lệch, kỹ thuật ATT&CK, quyết định chặn.

**Hạn chế:** thực nghiệm trên lab; lưu lượng hợp lệ do script tạo nên kém đa dạng hơn người dùng thật; Web-App IF chỉ xét HTTP không mã hóa; path traversal trong văn bản tự do còn bị bỏ sót nhiều.

**Hướng phát triển:**

- Chạy thử trên mạng doanh nghiệp, đo báo nhầm trên lưu lượng thật.
- Tương quan cảnh báo thành chuỗi sự cố.
- Mở rộng nguồn: `dns`, `tls`, HTTPS; thêm HIDS, EDR, WAF.
- Thử mô hình học sâu, so sánh với Isolation Forest.

## Bộ dữ liệu

Bộ dữ liệu (9 tệp, khoảng 1,45 GB) không đi kèm kho. Notebook 1 tự tải từ thư mục Google Drive về `data/` khi còn thiếu tệp; tải tay thì đặt cả thư mục vào `data/`. Mô tả tệp, nguồn gốc và cách kiểm tra mã băm: [`data/README.md`](data/README.md).

## Chạy lại notebook

```
python -m venv .venv
.venv\Scripts\pip install jupyter
.venv\Scripts\jupyter nbconvert --to notebook --execute --inplace 1_KLTN_BehaviorIF.ipynb
.venv\Scripts\jupyter nbconvert --to notebook --execute --inplace 2_KLTN_WebAppIF.ipynb
```

Python 3.13; ô đầu mỗi notebook cài đúng phiên bản thư viện đã dùng. Notebook 1 tải bộ dữ liệu về `data/` (xem [`data/README.md`](data/README.md)). Hai notebook xuất `net_if_model.joblib` và `web_app_if_model.joblib`; bộ dữ liệu và hai tệp này không đi kèm kho.

## Triển khai

Chép `suricata/anomaly/` và hai tệp joblib lên Suricata_IDS, cài rule, integration và Active Response trên Wazuh theo [`wazuh/README_wazuh.md`](wazuh/README_wazuh.md). Pipeline CI đóng gói sẵn `suricata/` và `wazuh/` thành artifact `ban-trien-khai`.

## Kiểm thử

```
pip install -r requirements-dev.txt
ruff check .
pytest --cov --cov-report=term
```

Các phép thử trong `tests/` chạy trên dữ liệu tự sinh. GitHub Actions chạy ruff, kiểm tra rule Wazuh, kiểm tra trùng lặp mã (jscpd), pytest và gitleaks mỗi lần push.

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

## Nguồn số liệu bối cảnh

- Verizon, *2026 Data Breach Investigations Report*, https://www.verizon.com/business/resources/reports/dbir/
- Hiệp hội An ninh mạng Quốc gia, *Khảo sát an ninh mạng tại Việt Nam năm 2025*, dẫn theo Báo Điện tử Chính phủ, 13/01/2026, https://baochinhphu.vn/nhieu-to-chuc-doanh-nghiep-bi-tan-cong-mang-nam-2025-102260113172625376.htm
