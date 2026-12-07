# Triển khai nhánh bất thường trên Suricata_IDS và Wazuh

```
anomaly.py (Suricata_IDS)       Wazuh agent (Suricata_IDS)      Wazuh manager
  --live eve.json                 localfile, log_format json      anomaly_rules.xml (100300-100310)
  → anomaly_alerts.jsonl  ──▶     tách trường JSON         ──▶    ├─ nhóm anomaly_notify → custom-telegram-anomaly → Telegram
                                                                  └─ rule 100309, 100310 → Active Response suricata-drop (agent Suricata_IPS)
```

Nhánh chữ ký giữ rule 100100, 100200-100292 (nhóm `ids,suricata`) và integration `custom-telegram`. Nhánh bất thường dùng dải 100300-100310, rule 100320 và nhóm `anomaly` (không chứa chuỗi `suricata`), nên hai kênh Telegram tách riêng.

## 1. Suricata_IDS

**Suricata** (thư mục `suricata/`):

- `eve-log.snippet.yaml`: bật `http-body`, `http-body-printable` cho sự kiện `alert`.
- `kltn_post_body.rules`: rule `sid:1990001` sinh alert cho mọi POST tới 192.168.10.0/24 để `eve.json` ghi kèm thân POST.
- `flow-timeouts.snippet.yaml`: `tcp.new` 10 giây, `tcp.closed` 5 giây (mặc định 60 giây) để bản ghi flow của luồng đã đóng hoặc chưa bắt tay xong tới sớm. Không hạ `tcp.new` xuống 5 giây: SYN gửi lại có khoảng nghỉ vượt 5 giây làm luồng bị tách thành nhiều bản ghi.

```bash
sudo suricata -T -c /etc/suricata/suricata.yaml && sudo systemctl restart suricata
```

**anomaly.py** chạy bằng dịch vụ `anomaly-ids`, thư mục làm việc `/opt/ml`:

```bash
sudo mkdir -p /opt/ml /var/log/suricata-anomaly
sudo cp suricata/anomaly/{anomaly.py,common.py,behavior.py,web.py,triage.py,whitelist.txt,dich_vu_cong_khai.txt} /opt/ml/
sudo cp net_if_model.joblib web_app_if_model.joblib /opt/ml/
sudo cp wazuh/anomaly-ids.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now anomaly-ids
journalctl -u anomaly-ids -n 30
```

- Tài khoản `User` của dịch vụ phải đọc được `eve.json` và ghi được `/var/log/suricata-anomaly`.
- Nhật ký khởi động in tham số của hai tham chiếu Behavior-IF (cửa sổ 30 giây, trượt 15 giây, chốt sau 75 giây, ngưỡng `0.6975` và `0.5795`) và số mục của danh sách loại trừ.
- Chép mã hoặc joblib mới vào `/opt/ml` thì chạy `sudo systemctl restart anomaly-ids`.
- `python3 anomaly.py --detect <eve.json>` chấm lại một tệp nhật ký, ghi `anomaly_detect.jsonl` ở thư mục hiện tại; chỉ thêm `--to-wazuh` khi muốn ghi vào tệp Wazuh đọc.

**Wazuh agent** trên Suricata_IDS: thêm khối `localfile` của `wazuh/agent_ossec.conf.snippet.xml` (`log_format` json, `location` trùng `ANOMALY_LOG`) vào `/var/ossec/etc/ossec.conf`, rồi `sudo systemctl restart wazuh-agent`.

## 2. Wazuh manager

1. Chép `anomaly_rules.xml` và `post_body_capture_rule.xml` (rule 100320 mức 0, ẩn alert của rule thu thân POST) vào `/var/ossec/etc/rules/`.
2. Chép script Telegram:
   ```bash
   sudo cp wazuh/custom-telegram-anomaly wazuh/custom-telegram-anomaly.py wazuh/attack_v20_playbook.json /var/ossec/integrations/
   sudo chmod 750 /var/ossec/integrations/custom-telegram-anomaly /var/ossec/integrations/custom-telegram-anomaly.py
   sudo chmod 640 /var/ossec/integrations/attack_v20_playbook.json
   sudo chown root:wazuh /var/ossec/integrations/custom-telegram-anomaly* /var/ossec/integrations/attack_v20_playbook.json
   ```
3. Áp `wazuh/ossec_anomaly.snippet.xml` vào `/var/ossec/etc/ossec.conf`: thêm `<group>suricata</group>` cho integration `custom-telegram` có sẵn của nhánh chữ ký và thêm integration `custom-telegram-anomaly` với `<group>anomaly_notify</group>`, `<hook_url>` là bot token, `<api_key>` là chat_id.
4. Áp `wazuh/suricata-drop.config.snippet.xml`: `<command>` `suricata-drop` (`timeout_allowed` yes) và `<active-response>` cho rule 100309, 100310 tại agent Suricata_IPS (`defined-agent`, id lấy bằng `sudo /var/ossec/bin/agent_control -l`); `<timeout>` là thời hạn chặn.
5. `sudo systemctl restart wazuh-manager`.

`custom-telegram-anomaly` là wrapper gọi `custom-telegram-anomaly.py` bằng python đi kèm Wazuh; lỗi ghi vào `/var/ossec/logs/integrations.log`. `attack_v20_playbook.json`, sinh bằng `build_attack_playbook.py` từ MITRE ATT&CK Enterprise 20.0 (STIX), cấp tên kỹ thuật, chiến thuật và mitigation cho thẻ mà không cần truy cập Internet. Thẻ không đưa giá trị tham số lên Telegram.

## 3. Active Response trên Suricata_IPS

```bash
sudo cp wazuh/suricata-drop /var/ossec/active-response/bin/
sudo chmod 750 /var/ossec/active-response/bin/suricata-drop
sudo chown root:wazuh /var/ossec/active-response/bin/suricata-drop
```

Suricata_IPS chạy nội tuyến AF_PACKET nên gói không đi qua iptables FORWARD. `suricata-drop` thêm vào `/var/lib/suricata/rules/custom.rules`:

```
drop ip <srcip> any -> any any (msg:"Wazuh AR - chan nguon bat thuong <srcip>"; flow:stateless; threshold: type limit, track by_src, count 1, seconds 15; sid:98xxxxxx; rev:1;)
```

rồi nạp lại rule bằng `suricatasc` (dự phòng tín hiệu USR2). Hết `<timeout>`, Wazuh gọi lại script với lệnh `delete` để gỡ rule.

- `flow:stateless` làm Suricata xếp rule là rule gói nên chặn cả luồng đã mở trước lúc chặn; thiếu từ khóa này, rule chỉ có địa chỉ IP là rule ip-only và chỉ xét gói đầu mỗi chiều của luồng.
- `threshold` chỉ giới hạn alert (mỗi nguồn một alert trong 15 giây), mọi gói vẫn bị drop.
- SID trong dải 98000000-98999999, tính từ địa chỉ IP, tách khỏi SID của rule tự viết.
- Nhật ký: `/var/ossec/logs/active-responses.log` trên agent Suricata_IPS (dòng `ADD`, `DELETE`).

## 4. Bộ rule và tín hiệu chặn

| Rule | Điều kiện | Mức | Telegram | Active Response |
|---|---|:-:|:-:|:-:|
| 100300 | `module` là `anomaly_if_rt`, `anomaly_web` hoặc `anomaly_web_body` | 3 | | |
| 100302 | `module` = `anomaly_web` | 10 | x | |
| 100303 | `module` = `anomaly_web_body` | 10 | x | |
| 100304 | cảnh báo web, `severity` = `high` | 12 | x | |
| 100307 | `module` = `anomaly_if_rt` | 10 | x | |
| 100308 | con của 100307, `severity` = `high` | 12 | x | |
| 100309 | `ar_action` = `block` | 12 | | x |
| 100310 | con của 100309, `episode_state` khác `ongoing` | 12 | x | x |

anomaly.py gom cảnh báo theo sự cố và tự quyết định tín hiệu chặn, Wazuh chỉ định tuyến, nên bộ rule không có rule tần suất hay `ignore`. 100309 đứng trước 100304 trong tệp để được xét trước.

Tín hiệu chặn (`ar_action` = `block`, `ar_target` = địa chỉ nguồn) chỉ phát cho nguồn ở vùng ngoài:

- Behavior-IF: cửa sổ mang loại `brute` (dò đăng nhập) hoặc `flood` (làm ngập) với mức tin cậy `xac_nhan`.
- Web-App IF: nguồn có từ `WEB_AR_N` = 10 giá trị bị gắn cờ trong `WEB_AR_TF` = 600 giây.

Lần chặn đầu của sự cố vào 100310 (chặn và gửi thẻ). Nguồn còn tấn công thì tín hiệu được phát lại sau `ANOMALY_RT_RENOTIFY_S` (Behavior-IF) hoặc `WEB_AR_REARM_S` (Web-App IF) giây với `episode_state` = `ongoing`, vào 100309: chặn lại nhưng không gửi thẻ. Đặt hai biến này bằng `<timeout>` của Active Response (cấu hình hiện tại 15 giây).

## 5. Trường của cảnh báo

| Trường | Ý nghĩa |
|---|---|
| `module` | `anomaly_if_rt` (Behavior-IF), `anomaly_web` (Web-Query IF), `anomaly_web_body` (Web-Body IF) |
| `srcip`, `dstip` | địa chỉ nguồn, đích |
| `score`, `severity` | điểm (1,0 khi bước kiểm tra miền gắn cờ); `high` khi (điểm − ngưỡng) / (1 − ngưỡng) ≥ 0,15 |
| `why` | tối đa ba đặc trưng của rừng có độ lệch z lớn nhất, ví dụ `log_n_ports(+50.0), svc_rarity(+14.6)` |
| `episode`, `episode_state` | mã sự cố; `new`, `escalated`, `new_behavior`, `confirmed`, `recurrence`, `blocked`, `ongoing` |
| `loai`, `ten_hanh_vi`, `ky_thuat`, `tin_cay` | loại hành vi hoặc loại tấn công web, kỹ thuật ATT&CK, mức tin cậy (`xac_nhan`, `suy_luan`, `thap`, `chua_du`) |
| `ar_action`, `ar_target`, `ar_reason` | tín hiệu chặn, địa chỉ cần chặn, lý do |
| `direction`, `window_start`, `n_conn`, `n_ports`, `dports`, `t_det_s`, `lat_s` | Behavior-IF: chiều, đầu cửa sổ, số kết nối, số cổng đích, thời gian phát hiện |
| `host`, `method`, `url`, `location`, `episode_requests` | Web-App IF: máy chủ, phương thức, đường dẫn, tham số bị gắn cờ, số request của sự cố |

## 6. Tham số vận hành

Biến môi trường của dịch vụ `anomaly-ids`:

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `EVE_JSON` | `/var/log/suricata/eve.json` | nhật ký đọc |
| `ANOMALY_LOG` | `/var/log/suricata-anomaly/anomaly_alerts.jsonl` | tệp cảnh báo Wazuh đọc |
| `ANOMALY_RT_INTERVAL_S` | theo joblib (10) | chu kỳ đọc và chấm lại của Behavior-IF, giây |
| `ANOMALY_RT_QUIET_MIN` | theo joblib (15) | thời gian yên lặng để đóng sự cố Behavior-IF, phút |
| `ANOMALY_RT_RECUR_S`, `WEB_RECUR_S` | 300 | yên lặng tối thiểu để báo `recurrence`, giây |
| `ANOMALY_RT_RENOTIFY_S`, `WEB_AR_REARM_S` | 15 | nhắc chặn khi nguồn còn tấn công, giây |
| `WEB_QUIET_S` | 900 | thời gian yên lặng để đóng sự cố web, giây |
| `WEB_AR_N`, `WEB_AR_TF` | 10, 600 | số giá trị bị gắn cờ và khung thời gian (giây) để chặn nguồn web |
| `WEB_TARGETS`, `WEB_SRC_SKIP` | 192.168.10.0/24, 192.168.20.0/24 | máy chủ web được chấm, nguồn bỏ qua |
| `WEB_FREE_FIELDS` | rỗng | thêm tên trường văn bản tự do |
| `ANOMALY_WHITELIST`, `ANOMALY_CONG_KHAI` | `whitelist.txt`, `dich_vu_cong_khai.txt` | danh sách loại trừ, dịch vụ công khai |
| `ANOMALY_PERF` | 0 | 1: ghi CPU, RSS, thời gian chấm vào `anomaly_perf.jsonl` |

- `whitelist.txt`: IP hoặc CIDR bên ngoài đã xác minh lành tính qua tên TLS/DNS trong `eve.json`, mỗi dòng kèm ghi chú. Behavior-IF bỏ mọi luồng có đầu bên kia thuộc danh sách trước khi dựng cửa sổ; Web-App IF, notebook và số liệu đánh giá không dùng danh sách này.
- `dich_vu_cong_khai.txt`: dịch vụ của vùng nạn nhân mở cho bên ngoài, mỗi dòng `giao_thức cổng`. Kết nối từ vùng ngoài tới các dịch vụ này nhận độ hiếm của khóa chiều vào phổ biến nhất; dùng chung cho notebook và runtime.

## 7. Kiểm thử bộ rule

```bash
sudo /var/ossec/bin/wazuh-logtest
```

Dán từng dòng (mẫu soạn tay):

```
{"module": "anomaly_web", "srcip": "172.16.99.10", "dstip": "192.168.10.20", "host": "192.168.10.20", "location": "query:id", "score": 0.766, "severity": "high", "why": "n_squote(+50.0), n_kw(+21.3)", "episode_state": "new"}
{"module": "anomaly_if_rt", "srcip": "192.168.10.20", "dstip": "192.168.20.20", "score": 0.62, "severity": "medium", "ten_hanh_vi": "Dò quét dịch vụ", "why": "log_n_ports(+50.0)", "episode_state": "new"}
{"module": "anomaly_if_rt", "srcip": "172.16.99.10", "dstip": "192.168.10.20", "score": 0.752, "severity": "high", "ten_hanh_vi": "Làm ngập dịch vụ", "tin_cay": "xac_nhan", "why": "log_peak_cpm(+10.8)", "episode_state": "escalated", "ar_action": "block", "ar_target": "172.16.99.10"}
{"module": "anomaly_if_rt", "srcip": "172.16.99.10", "dstip": "192.168.10.20", "score": 0.752, "severity": "high", "ten_hanh_vi": "Làm ngập dịch vụ", "tin_cay": "xac_nhan", "why": "log_peak_cpm(+10.8)", "episode_state": "ongoing", "ar_action": "block", "ar_target": "172.16.99.10"}
```

Kết quả mong đợi theo thứ tự: 100304 (mức 12), 100307 (mức 10), 100310 (mức 12, chặn và gửi thẻ), 100309 (mức 12, chặn, không gửi thẻ).

Kiểm tra chặn trên hạ tầng: chạy `ping` từ vùng tấn công tới máy nạn nhân trong lúc chạy kịch bản dò đăng nhập hoặc làm ngập. Giữa dòng `ADD` và `DELETE` của `active-responses.log`, ping phải mất gói rồi thông lại sau `DELETE`; nhánh chữ ký ghi `Traffic BLOCKED` (rule 100205) trong thời gian chặn. Bộ rule đã chạy trên Wazuh 4.12.0.
