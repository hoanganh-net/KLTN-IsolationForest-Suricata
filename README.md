# Isolation Forest phát hiện bất thường từ sự kiện của Suricata

Mã nguồn khóa luận *Nghiên cứu ứng dụng thuật toán Isolation Forest trong phát hiện bất thường từ sự kiện an ninh mạng của Suricata*. Sinh viên: Phạm Lê Hoàng Anh (24TX810002). Giảng viên hướng dẫn: ThS. Nguyễn Thanh Nhã.

Nhánh phát hiện bất thường chạy song song với nhánh chữ ký của Suricata trên cùng `eve.json`. Hai mô-đun Isolation Forest học trên lưu lượng bình thường, chấm điểm trực tuyến và đẩy cảnh báo vào Wazuh để phân mức, gửi Telegram và chặn nguồn bằng Active Response.

| Mô-đun | Bản ghi `eve.json` | Đơn vị chấm | Mô hình |
|---|---|---|---|
| Behavior-IF | `flow` | cặp máy (`src_ip`, `dest_ip`) trong cửa sổ 30 giây | tham chiếu chiều ra (7 đặc trưng), tham chiếu chiều vào (5 đặc trưng) |
| Web-App IF | `http` (query string), `alert` của rule thu thân POST | giá trị tham số | Web-Query IF (12 đặc trưng), Web-Body IF (11 đặc trưng) |

## Kiến trúc

![Luồng dữ liệu của nhánh phát hiện bất thường](docs/luong_du_lieu.png)

- **Ngoại tuyến:** hai notebook huấn luyện, chọn ngưỡng trên tập kiểm định, đánh giá trên tập kiểm thử và xuất `net_if_model.joblib`, `web_app_if_model.joblib`.
- **Trực tuyến:** `suricata/anomaly/anomaly.py` chạy trên Suricata_IDS, đọc `eve.json`, ghi cảnh báo JSON vào `/var/log/suricata-anomaly/anomaly_alerts.jsonl`.
- **Wazuh:** agent đọc tệp cảnh báo, manager phân mức bằng rule 100300-100320, gửi Telegram qua `custom-telegram-anomaly` và gọi `suricata-drop` trên Suricata_IPS khi cảnh báo mang tín hiệu chặn. Cách triển khai: [`wazuh/README_wazuh.md`](wazuh/README_wazuh.md).

![Sơ đồ hệ thống mạng thực nghiệm](docs/so_do_mang.png)

Hạ tầng trên EVE-NG gồm vùng tấn công (172.16.99.0/24), vùng nạn nhân (VLAN 10, 192.168.10.0/24) và vùng quản trị (VLAN 20, 192.168.20.0/24). Suricata_IPS đặt nội tuyến, Suricata_IDS nhận bản sao lưu lượng qua SPAN.

## Behavior-IF

**Lọc luồng.** Chỉ xét luồng IPv4 từ vùng nạn nhân ra ngoài hoặc sang vùng quản trị (chiều ra) và từ vùng ngoài vào vùng nạn nhân (chiều vào). Bỏ luồng tới cổng 0, 53, 5353, 5355, 137, 138, 123; bỏ luồng có đầu bên kia là địa chỉ multicast, loopback, link-local, reserved hoặc nằm trong danh sách loại trừ `whitelist.txt` (chỉ ở runtime); bỏ bản ghi ngược chiều ở chiều vào (cổng nguồn < 1024 ≤ cổng đích, không có SYN hoặc không phải TCP).

**Cửa sổ.** Các luồng cùng `src_ip`, `dest_ip` có `flow.start` trong cửa sổ 30 giây được gộp thành một mẫu, bước trượt 15 giây. Cửa sổ được chấm lại mỗi 10 giây trên các luồng đã tới, báo ngay ở lần đầu điểm vượt ngưỡng và chốt 75 giây sau cuối cửa sổ.

![Cửa sổ trượt 30 giây, bước 15 giây](docs/cua_so_truot.png)

**Đặc trưng** (`behavior_features.py`), tính từ `flow.start`, `flow.end`, `flow.bytes_toserver`, `flow.bytes_toclient`, `dest_port`, `proto`, `tcp.state`:

| Đặc trưng | Cách tính | Chiều ra | Chiều vào |
|---|---|:-:|:-:|
| `log_peak_cpm` | log(1 + số kết nối nhiều nhất trong 60 giây) | x | x |
| `log_throughput` | log(1 + tổng byte / tổng thời lượng luồng) | x | x |
| `log_n_ports` | log(1 + số cổng đích khác nhau) | x | x |
| `frac_incomplete` | tỷ lệ luồng dừng ở `syn_sent`, `syn_recv` trên tổng số luồng | x | x |
| `svc_rarity` | trung bình của −log10((n(k) + 1) / (N + 1)), k là khóa dịch vụ (chiều, vùng đầu kia, giao thức, cổng), n(k) và N đếm trên tập huấn luyện | x | x |
| `sqrt_mb_out` | căn bậc hai của số MB gửi đi | x | |
| `sqrt_mb_in` | căn bậc hai của số MB nhận về | x | |

Bốn đại lượng `log_n_conn`, `frac_out`, `periodicity`, `uniformity` không vào rừng, chỉ dùng cùng các đặc trưng trên để gán loại hành vi, kỹ thuật MITRE ATT&CK và mức tin cậy cho cảnh báo (`suricata/anomaly/triage.py`, dùng chung cho notebook và runtime). Kết nối từ vùng ngoài tới dịch vụ khai báo trong `dich_vu_cong_khai.txt` nhận độ hiếm của khóa chiều vào phổ biến nhất.

**Mô hình và ngưỡng.** 300 cây, seed cố định; ngưỡng là phân vị (1 − SCORE_Q) của điểm huấn luyện.

| Tham chiếu | Dữ liệu huấn luyện | Mẫu con | Chọn ngưỡng | Ngưỡng (scikit-learn) |
|---|---|---|---|---|
| Chiều ra | 1.291.533 cửa sổ | 65.536 | SCORE_Q lớn nhất trong lưới 0,0002-0,03 có không quá 1 cảnh báo nhầm mỗi giờ trên tập kiểm định: 0,0005 (0,78 mỗi giờ, 621.142 cửa sổ, 319 giờ) | 0,697458 |
| Chiều vào | 53.812 cửa sổ chiều vào và 53.812 cửa sổ chiều ra lấy ngẫu nhiên | 1.024 | mọi nấc đều 0 cảnh báo nhầm nên lấy điểm cao nhất của cửa sổ bình thường trên tập kiểm định (26.334 cửa sổ, 161 giờ) | 0,579467 |

Tập kiểm định được phát lại theo đúng thứ tự Suricata ghi bản ghi, cảnh báo được gom theo sự cố như anomaly.py. Mỗi cảnh báo ghi tối đa ba đặc trưng của rừng có |z| lớn nhất, z = (x − trung vị) / (1,4826 × MAD) tính trên tập huấn luyện.

**Kết quả trên tập kiểm thử.**

| Chỉ số | Giá trị |
|---|---|
| FPR theo cửa sổ, chiều ra / chiều vào | 0,117% (671/575.145) / 0% (0/17.507) |
| Cảnh báo nhầm mỗi giờ, chiều ra | 0,74 (373 trong 504,7 giờ); 0,97 nếu chỉ tính 386 giờ có lưu lượng nền |
| Recall theo cửa sổ | 100% (3.903/3.903) |
| Recall theo lượt, phiên tấn công | 100% (413/413 lượt chiều ra, 5/5 phiên chiều vào) |
| Precision theo cửa sổ | 85,33% |

| Hành vi | Sàn | Chấm khi cửa sổ còn mở | Chấm khi cửa sổ đóng |
|---|---|---|---|
| Dò quét vùng quản trị (`scan_mgmt`) | 61 s | 73 s (129) | 145 s (164) |
| Dò đăng nhập vùng quản trị (`auth_mgmt`) | 64 s | 72 s (107) | 144 s (174) |
| Dò quét từ ngoài (`scan_in`) | 62 s | 65 s (68) | 141 s (142) |
| Làm ngập từ ngoài (`flood_in`) | 3 s | 6 s (77) | 418 s (786) |
| Exfiltration (`exfil`) | 103 s | 114 s (447) | 147 s (447) |
| Tải công cụ (`download`) | 96 s | 112 s (152) | 146 s (165) |

Độ trễ tính theo giờ thật từ luồng đầu tiên của lượt, trung vị (tối đa). Sàn là lúc Suricata ghi bản ghi đầu tiên của lượt.

![Recall của Behavior-IF theo hành vi](docs/behavior_if_recall.png)

![Cảnh báo nhầm mỗi giờ của hai chiều theo ngưỡng](docs/behavior_if_nguong.png)

![Recall của hai chiều theo ngưỡng](docs/behavior_if_recall_nguong.png)

## Web-App IF

**Tách giá trị.**

- Query string lấy từ `http.url` của bản ghi `http`.
- Thân POST lấy từ `http.http_request_body` (base64, dự phòng `http_request_body_printable`) của alert do rule `sid:1990001` (`suricata/kltn_post_body.rules`) sinh cho mọi POST tới vùng nạn nhân. Thân được tách theo multipart (bỏ trường tệp), JSON (các lá kiểu chuỗi) hoặc form (`parse_qsl`), giải mã phần trăm hai lớp.
- Chỉ chấm request tới `WEB_TARGETS` (mặc định 192.168.10.0/24), bỏ nguồn thuộc `WEB_SRC_SKIP` (mặc định vùng quản trị). Giá trị đã gặp khi huấn luyện ở trường ngắn có tập giá trị cố định và đường dẫn đã gặp được bỏ qua; giá trị là URL hợp lệ chỉ được chấm ở các tham số query của URL đó.

**Định tuyến.**

| Đơn vị | Mô hình |
|---|---|
| Tham số query string, trường ngắn của thân POST | Web-Query IF |
| Trường văn bản tự do, xác định theo tên trường: `comment`, `content`, `message`, `body`, `title`, `your-message`, `your-subject`, `mtxMessage` (bổ sung bằng `WEB_FREE_FIELDS`) | Web-Body IF, sau khi bỏ thẻ định dạng ứng dụng cho phép |
| Đoạn trông như mã trong văn bản tự do: từ dài từ 3 ký tự, có chữ hoặc số, mang ký hiệu nối lệnh, ngoặc góc, mã hóa phần trăm hoặc bắt đầu như đường dẫn | Web-Query IF |

**Đặc trưng từ vựng** (`web_features.py`): `log_len`, `r_nonalnum`, `r_digit`, `r_upper`, `entropy`, `n_squote`, `n_dquote`, `n_paren`, `n_punct_inj` (số ký tự `;|&$\{}` và dấu huyền), `n_kw` (26 từ khóa SQL, script, đường dẫn hệ thống cùng các mẫu `--`, `/*`, `../`, thẻ HTML), `max_run_sym` (chuỗi ký hiệu liền nhau dài nhất); Web-Query IF thêm `n_slash`. Hai đại lượng `n_angle`, `n_pct` không vào rừng mà dùng cho bước kiểm tra miền: chúng bằng 0 ở mọi đơn vị huấn luyện của Web-Query IF nên giá trị có `<`, `>` hoặc `%xx` còn sót sau giải mã nhận điểm 1,0.

**Ngưỡng.** 300 cây, mẫu con 1.024; SCORE_Q = 0,003 là nấc lớn nhất trong lưới 12 nấc có FPR theo giá trị trên tập kiểm định không quá 0,2%.

| Mô hình | Đơn vị huấn luyện | Ngưỡng tự cài / scikit-learn | FPR kiểm định |
|---|---|---|---|
| Web-Query IF | 63.786 | 0,6764 / 0,6785 | 0,169% (40.755 giá trị) |
| Web-Body IF | 35.055 | 0,6508 / 0,6466 | 0,120% (15.053 giá trị) |

**Kết quả trên tập kiểm thử** (bản tự cài; request hợp lệ của script duyệt web, gửi tay trên lab, CSIC 2010 và nguồn tổng hợp; tấn công của lab, CSIC 2010, ECML/PKDD 2007 và chuỗi ghép):

| Chỉ số | GET | POST |
|---|---|---|
| Request hợp lệ / tấn công | 27.010 / 12.207 | 19.459 / 8.748 |
| Recall, bốn loại | 98,12% | 92,56% |
| Recall, SQL Injection và XSS | 99,49% | 97,67% |
| Recall, command injection / path traversal | 94,41% / 92,55% | 87,62% / 72,29% |
| FPR theo request | 0,426% | 0,509% |

FPR theo giá trị: Web-Query IF 0,115% (138/120.242), Web-Body IF 0,317% (76/23.999).

![FPR kiểm định theo giá trị của Web-App IF theo SCORE_Q](docs/web_app_if_nguong.png)

![Recall của Web-App IF với SQL Injection và XSS](docs/web_app_if_recall_sqli_xss.png)

![Phân bố điểm của Web-Query IF và Web-Body IF với SQL Injection và XSS](docs/web_app_if_phan_bo_sqli_xss.png)

![Recall của Web-App IF với command injection và path traversal](docs/web_app_if_recall_cmdi_pt.png)

![Phân bố điểm của Web-Query IF và Web-Body IF với command injection và path traversal](docs/web_app_if_phan_bo_cmdi_pt.png)

## Kiểm chứng cài đặt

`isolationforest.py` cài lại Isolation Forest bằng NumPy theo Liu, Ting và Zhou (2008); `anomaly.py` dùng `sklearn.ensemble.IsolationForest`. Hai bản dùng bộ sinh số ngẫu nhiên khác nhau nên được so theo thứ hạng điểm và quyết định tại ngưỡng.

| Mô hình | Spearman giữa hai bản | Dữ liệu so |
|---|---|---|
| Behavior-IF, chiều ra | 0,9961 | 5.000 cửa sổ kiểm định |
| Behavior-IF, chiều vào | 0,8731 | 5.000 cửa sổ kiểm định |
| Web-Query IF | 0,9770 | 30.668 đơn vị kiểm định |
| Web-Body IF | 0,9896 | 15.053 giá trị kiểm định |

- Tại ngưỡng vận hành, hai bản cho cùng quyết định trên 3.616/3.616 cửa sổ tấn công chiều ra, 287/287 cửa sổ tấn công chiều vào, 99,75% request GET và 99,50% request POST. Bản scikit-learn của Web-App IF đạt recall 98,44% (GET), 93,36% (POST), FPR 0,415% và 0,406%.
- `anomaly.py` và notebook: dữ liệu kiểm thử phát lại qua đường xử lý của chương trình cho cùng quyết định trên 39.217 request GET và 28.207 request POST. Hai lát 28 giờ của Behavior-IF, phát lại theo thứ tự Suricata ghi bản ghi, cho 173 và 20 cảnh báo, trùng từng cảnh báo về cặp máy, cửa sổ và trạng thái sự cố.

## Xử lý cảnh báo trên Wazuh

| Rule | Điều kiện | Mức | Telegram | Active Response |
|---|---|:-:|:-:|:-:|
| 100300 | `module` là `anomaly_if_rt`, `anomaly_web` hoặc `anomaly_web_body` | 3 | | |
| 100302 | `module` = `anomaly_web` | 10 | x | |
| 100303 | `module` = `anomaly_web_body` | 10 | x | |
| 100304 | cảnh báo web, `severity` = `high` | 12 | x | |
| 100307 | `module` = `anomaly_if_rt` | 10 | x | |
| 100308 | con của 100307, `severity` = `high` | 12 | x | |
| 100309 | `ar_action` = `block` (nhắc chặn khi sự cố còn tiếp diễn) | 12 | | x |
| 100310 | con của 100309, `episode_state` khác `ongoing` | 12 | x | x |
| 100320 | alert của rule thu thân POST (`KLTN POST body capture`) | 0 | | |

- `severity` = `high` khi (điểm − ngưỡng) / (1 − ngưỡng) ≥ 0,15.
- anomaly.py gom cảnh báo theo sự cố: Behavior-IF theo cặp máy, Web-App IF theo cặp nguồn và máy chủ web, mỗi request tối đa một cảnh báo. Trong một sự cố, cảnh báo chỉ được phát khi mức tăng, có loại hành vi mới, một loại lần đầu đạt mức tin cậy cao, hành vi lặp lại sau 300 giây yên lặng hoặc cần nhắc chặn.
- Tín hiệu chặn (`ar_action` = `block`, `ar_target` = địa chỉ nguồn) chỉ phát cho nguồn ở vùng ngoài: với Behavior-IF khi cửa sổ mang loại dò đăng nhập hoặc làm ngập ở mức tin cậy cao, với Web-App IF khi nguồn có từ 10 giá trị bị gắn cờ trong 600 giây.

![Trình tự cảnh báo, nâng mức và chặn nguồn](docs/luong_canh_bao.png)

![Mẫu thẻ cảnh báo bất thường gửi qua Telegram](docs/the_canh_bao_telegram.png)

## Thực nghiệm trên hệ thống triển khai (30/11/2026)

Behavior-IF, thời gian phát hiện tính từ luồng đầu tiên của cửa sổ; điểm là của cảnh báo có mức tin cậy cao nhất trong lượt:

| Kịch bản | Tham chiếu | Điểm | Rule | Chặn nguồn | Phát hiện |
|---|---|---|---|---|---|
| Dò quét cổng và dịch vụ | chiều vào | 0,781 | 100308 | Không | 10 giây |
| Brute-force SSH | chiều vào | 0,678 | 100308, 100310 | Có | 31 giây |
| Flooding dịch vụ web | chiều vào | 0,752 | 100307, 100308, 100310 | Có | 5 giây |
| Dò quét vùng quản trị từ máy nạn nhân | chiều ra | 0,813 | 100308 | Không | 9 giây |
| Exfiltration | chiều ra | 0,824 | 100308 | Không | 26 giây |

Web-App IF, thời gian phát hiện tính từ lúc Suricata ghi nhận request:

| Kịch bản | Mô hình | Điểm | Rule | Phát hiện |
|---|---|---|---|---|
| SQL Injection, tham số query | Web-Query IF | 0,766 | 100304 | 2,1 giây |
| SQL Injection, trường bình luận | Web-Body IF | 0,660 | 100303 | 2,5 giây |
| Stored XSS | Web-Query IF (đoạn mã), kiểm tra miền | 1,000 | 100304 | 3,6 giây |
| Reflected XSS | Web-Query IF, kiểm tra miền | 1,000 | 100304 | 1,1 giây |
| Command injection, trường ngắn POST | Web-Query IF | 0,731 | 100304 | 3,3 giây |
| Path traversal | Web-Query IF | 0,760 | 100304 | 0,3 giây |

Khai thác lỗ hổng:

| Lỗ hổng | Web-App IF | Behavior-IF | Nhánh chữ ký |
|---|---|---|---|
| CVE-2025-55182 (React2Shell) | Web-Query IF, 0,871, 5 giây | chiều ra, 0,730, 13 giây | Có |
| CVE-2026-42271 (LiteLLM) | Web-Query IF, kiểm tra miền, 1,000, 1 giây | chiều ra 0,710, 26 giây; chiều vào 0,598, 27 giây | Không |
| CVE-2026-64638 (WordPress) | Web-Query IF, kiểm tra miền, 1,000, 1 giây | Không tham gia | Có |
| CVE-2026-115934 (Craft CMS) | Web-Query IF, 0,830-0,834, 0-3 giây | chiều vào, 0,643, 84 giây | Không |
| CVE-2026-119347 (Next.js) | Không | Không tham gia | Không |

Tài nguyên của anomaly.py trên Suricata_IDS: trung bình 1,5% một lõi CPU khi chỉ có lưu lượng nền (5,6 giờ), cao nhất 12,2% ở lượt flooding; RAM 351-359 MB.

## Kiểm thử tự động

Kho không chứa dữ liệu thật nên các phép thử trong `tests/` chạy trên dữ liệu tự sinh có hạt giống cố định. Kết quả trên bộ dữ liệu vẫn là output của hai notebook.

| Tệp | Nội dung kiểm |
|---|---|
| `test_isolationforest.py` | c(n), dải điểm, xếp hạng ngoại lai, tái lập theo hạt giống, chấm song song trùng chấm tuần tự, tương quan hạng với scikit-learn, z-score bền vững |
| `test_web_features.py` | Đặc trưng từ vựng, tách đơn vị, đoạn mã trong văn bản tự do, thẻ được phép, kiểm tra miền, huấn luyện và chọn ngưỡng theo FPR |
| `test_behavior_features.py` | Cột của hai tham chiếu, lịch chấm cửa sổ, độ hiếm dịch vụ, mức ưu tiên, huấn luyện và chấm tham chiếu |
| `test_triage.py` | Gán loại hành vi, kỹ thuật ATT&CK, mức tin cậy, điều kiện chặn, trạng thái sự cố của Behavior-IF và Web-App IF |
| `test_common.py` | Đọc eve.json kiểu tail, danh sách loại trừ, ngưỡng theo phân vị, chấm điểm, ghi cảnh báo cho Wazuh |
| `test_nhat_quan.py` | Hàm trích chọn đặc trưng của `behavior.py`, `web.py` cho kết quả trùng `behavior_features.py`, `web_features.py` |
| `test_he_thong.py` | Chạy engine của `anomaly.py` trên eve.json tự sinh: dò quét, dò đăng nhập SSH, bốn loại tấn công web, tới bản ghi cảnh báo và tín hiệu chặn |

```
pip install -r requirements-dev.txt
ruff check .
pytest --cov --cov-report=term
```

Pipeline GitHub Actions (`.github/workflows/ci.yml`) chạy ruff, pytest kèm báo cáo độ phủ và gitleaks mỗi lần push. Khi push, gitleaks quét các commit mới. Khi chạy tay bằng nút Run workflow trên tab Actions, gitleaks quét toàn bộ lịch sử commit. Báo cáo kiểm thử và độ phủ lưu ở mục Artifacts của từng lần chạy. Triển khai lên Suricata_IDS và Wazuh Manager vẫn làm thủ công.

## Chạy lại

```
python -m venv .venv
.venv\Scripts\pip install jupyter
.venv\Scripts\jupyter nbconvert --to notebook --execute --inplace 1_KLTN_BehaviorIF.ipynb
.venv\Scripts\jupyter nbconvert --to notebook --execute --inplace 2_KLTN_WebAppIF.ipynb
```

- Python 3.13. Ô đầu của mỗi notebook cài numpy 2.5.3, scikit-learn 1.9.1, pandas 3.0.5 cùng scipy, matplotlib, joblib, gdown; khác phiên bản thì cây có thể khác.
- Notebook 1 tải bộ dữ liệu về `data/` (xem `data/README.md`) và xuất `net_if_model.joblib`; notebook 2 chỉ đọc `data/` và xuất `web_app_if_model.joblib`. Hình kết quả ghi vào `docs/`.
- Bộ dữ liệu và hai tệp joblib không đi kèm kho.

## Cấu trúc kho

| Đường dẫn | Nội dung |
|---|---|
| `1_KLTN_BehaviorIF.ipynb`, `2_KLTN_WebAppIF.ipynb` | Huấn luyện, chọn ngưỡng, đánh giá, xuất mô hình |
| `behavior_features.py`, `web_features.py` | Cửa sổ, tách đơn vị, đặc trưng, huấn luyện, chấm điểm, chọn ngưỡng; không giữ trạng thái |
| `isolationforest.py` | Isolation Forest cài bằng NumPy để đối chiếu với scikit-learn |
| `suricata/anomaly/` | Chương trình trực tuyến: `anomaly.py`, `common.py`, `behavior.py`, `web.py`, `triage.py`, `whitelist.txt`, `dich_vu_cong_khai.txt` |
| `suricata/` | Rule thu thân POST, cấu hình `eve-log` và `flow-timeouts` của Suricata_IDS |
| `wazuh/` | Bộ rule, integration Telegram, Active Response `suricata-drop`, dịch vụ `anomaly-ids` |
| `docs/` | Hình của README |
| `data/` | Chỗ đặt bộ dữ liệu, xem `data/README.md` |
| `tests/`, `pyproject.toml`, `requirements-dev.txt` | Kiểm thử tự động, cấu hình ruff, pytest, độ phủ |
| `.github/workflows/ci.yml` | Pipeline CI: ruff, pytest, gitleaks |
