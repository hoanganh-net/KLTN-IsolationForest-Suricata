# Triển khai nhánh bất thường trên Suricata_IDS và Wazuh

```
anomaly.py (Suricata_IDS)       Wazuh agent (Suricata_IDS)      Wazuh manager
  --live eve.json                 localfile, log_format json      anomaly_rules.xml (100300-100310)
  → anomaly_alerts.jsonl  ──▶     tách trường JSON         ──▶    ├─ nhóm anomaly_notify → custom-telegram-anomaly → Telegram
                                                                  └─ rule 100309, 100310 → Active Response suricata-drop (agent Suricata_IPS)
```

Rule 100300-100320 và nhóm `anomaly` tách khỏi rule và kênh Telegram của nhánh chữ ký.

## 1. Suricata_IDS

Áp các tệp trong `suricata/` rồi khởi động lại Suricata:

- `eve-log.snippet.yaml`: bật `http-body`, `http-body-printable` cho sự kiện `alert`.
- `kltn_post_body.rules`: rule `sid:1990001` sinh alert cho mọi POST tới 192.168.10.0/24 để `eve.json` ghi kèm thân POST.
- `flow-timeouts.snippet.yaml`: `tcp.new` 10 giây, `tcp.closed` 5 giây để bản ghi flow tới sớm.

```bash
sudo suricata -T -c /etc/suricata/suricata.yaml && sudo systemctl restart suricata
```

Cài `anomaly.py` thành dịch vụ `anomaly-ids`:

```bash
sudo mkdir -p /opt/ml /var/log/suricata-anomaly
sudo cp suricata/anomaly/{anomaly.py,common.py,behavior.py,web.py,triage.py,whitelist.txt,dich_vu_cong_khai.txt} /opt/ml/
sudo cp net_if_model.joblib web_app_if_model.joblib /opt/ml/
sudo cp wazuh/anomaly-ids.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now anomaly-ids
journalctl -u anomaly-ids -n 30
```

Tài khoản chạy dịch vụ cần quyền đọc `eve.json` và ghi `/var/log/suricata-anomaly`; cập nhật mã hoặc joblib thì khởi động lại dịch vụ.

Wazuh agent: thêm khối `localfile` của `wazuh/agent_ossec.conf.snippet.xml` vào `/var/ossec/etc/ossec.conf`, rồi `sudo systemctl restart wazuh-agent`.

## 2. Wazuh manager

1. Chép `anomaly_rules.xml` và `post_body_capture_rule.xml` vào `/var/ossec/etc/rules/`.
2. Chép script Telegram và `attack_v20_playbook.json` (dữ liệu ATT&CK cho thẻ, sinh bằng `build_attack_playbook.py`):
   ```bash
   sudo cp wazuh/custom-telegram-anomaly wazuh/custom-telegram-anomaly.py wazuh/attack_v20_playbook.json /var/ossec/integrations/
   sudo chmod 750 /var/ossec/integrations/custom-telegram-anomaly /var/ossec/integrations/custom-telegram-anomaly.py
   sudo chmod 640 /var/ossec/integrations/attack_v20_playbook.json
   sudo chown root:wazuh /var/ossec/integrations/custom-telegram-anomaly* /var/ossec/integrations/attack_v20_playbook.json
   ```
3. Áp `ossec_anomaly.snippet.xml` vào `/var/ossec/etc/ossec.conf`: thêm `<group>suricata</group>` cho integration `custom-telegram` của nhánh chữ ký, thêm integration `custom-telegram-anomaly` với `<group>anomaly_notify</group>`, `<hook_url>` là bot token, `<api_key>` là chat_id.
4. Áp `suricata-drop.config.snippet.xml`: lệnh `suricata-drop` và `<active-response>` cho rule 100309, 100310 tại agent Suricata_IPS (`defined-agent`, id xem bằng `sudo /var/ossec/bin/agent_control -l`); `<timeout>` là thời hạn chặn.
5. `sudo systemctl restart wazuh-manager`. Lỗi của integration ghi ở `/var/ossec/logs/integrations.log`.

## 3. Active Response trên Suricata_IPS

```bash
sudo cp wazuh/suricata-drop /var/ossec/active-response/bin/
sudo chmod 750 /var/ossec/active-response/bin/suricata-drop
sudo chown root:wazuh /var/ossec/active-response/bin/suricata-drop
```

`suricata-drop` thêm rule `drop` cho địa chỉ nguồn rồi gỡ khi hết `<timeout>`; nhật ký ở `/var/ossec/logs/active-responses.log`.

## 4. Bộ rule

| Rule | Điều kiện | Mức | Telegram | Active Response |
|---|---|:-:|:-:|:-:|
| 100300 | cảnh báo của nhánh bất thường | 3 | | |
| 100302, 100303 | cảnh báo Web-Query IF, Web-Body IF | 10 | x | |
| 100304 | cảnh báo web, `severity` = `high` | 12 | x | |
| 100307 | cảnh báo Behavior-IF | 10 | x | |
| 100308 | cảnh báo Behavior-IF, `severity` = `high` | 12 | x | |
| 100309 | `ar_action` = `block` | 12 | | x |
| 100310 | chặn lần đầu của sự cố | 12 | x | x |
| 100320 | alert của rule thu thân POST | 0 | | |

![Trình tự cảnh báo, nâng mức và chặn nguồn](../docs/luong_canh_bao.png)

## 5. Tham số vận hành

| Biến môi trường | Mặc định | Ý nghĩa |
|---|---|---|
| `EVE_JSON` | `/var/log/suricata/eve.json` | nhật ký đọc |
| `ANOMALY_LOG` | `/var/log/suricata-anomaly/anomaly_alerts.jsonl` | tệp cảnh báo Wazuh đọc |
| `ANOMALY_RT_RENOTIFY_S`, `WEB_AR_REARM_S` | 15 | nhắc chặn khi nguồn còn tấn công, đặt bằng `<timeout>` |
| `WEB_TARGETS`, `WEB_SRC_SKIP` | 192.168.10.0/24, 192.168.20.0/24 | máy chủ web được chấm, nguồn bỏ qua |
| `ANOMALY_WHITELIST`, `ANOMALY_CONG_KHAI` | `whitelist.txt`, `dich_vu_cong_khai.txt` | địa chỉ ngoài đã xác minh lành tính, dịch vụ mở cho bên ngoài |

Các biến còn lại đọc ở `common.py`, `behavior.py`, `web.py`.

## 6. Kiểm thử bộ rule

Chạy `sudo /var/ossec/bin/wazuh-logtest` rồi dán từng dòng:

```
{"module": "anomaly_web", "srcip": "172.16.99.10", "dstip": "192.168.10.20", "host": "192.168.10.20", "location": "query:id", "score": 0.766, "severity": "high", "why": "n_squote(+50.0), n_kw(+21.3)", "episode_state": "new"}
{"module": "anomaly_if_rt", "srcip": "192.168.10.20", "dstip": "192.168.20.20", "score": 0.62, "severity": "medium", "ten_hanh_vi": "Dò quét dịch vụ", "why": "log_n_ports(+50.0)", "episode_state": "new"}
{"module": "anomaly_if_rt", "srcip": "172.16.99.10", "dstip": "192.168.10.20", "score": 0.752, "severity": "high", "ten_hanh_vi": "Làm ngập dịch vụ", "tin_cay": "xac_nhan", "why": "log_peak_cpm(+10.8)", "episode_state": "escalated", "ar_action": "block", "ar_target": "172.16.99.10"}
{"module": "anomaly_if_rt", "srcip": "172.16.99.10", "dstip": "192.168.10.20", "score": 0.752, "severity": "high", "ten_hanh_vi": "Làm ngập dịch vụ", "tin_cay": "xac_nhan", "why": "log_peak_cpm(+10.8)", "episode_state": "ongoing", "ar_action": "block", "ar_target": "172.16.99.10"}
```

Kết quả mong đợi: 100304, 100307, 100310 (chặn và gửi thẻ), 100309 (chặn, không gửi thẻ). Đã chạy trên Wazuh 4.12.0.
