"""Cấu hình chung cho bộ kiểm thử tự động.

Kho không chứa dữ liệu thật (bộ dữ liệu và tệp joblib chia sẻ riêng), nên mọi phép thử chạy trên dữ liệu tự sinh có hạt
giống cố định. Thư mục gốc của kho và suricata/anomaly được thêm vào sys.path để import cả module của notebook lẫn module
của chương trình trực tuyến.
"""
import os
import sys
import tempfile

GOC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ANOMALY = os.path.join(GOC, "suricata", "anomaly")
for p in (GOC, ANOMALY):
    if p not in sys.path:
        sys.path.insert(0, p)

# common.py đọc ANOMALY_LOG lúc import: trỏ sang thư mục tạm để không ghi vào /var/log khi chạy kiểm thử.
_TAM = tempfile.mkdtemp(prefix="kltn_test_")
os.environ.setdefault("ANOMALY_LOG", os.path.join(_TAM, "anomaly_alerts.jsonl"))
