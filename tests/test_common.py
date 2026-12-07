"""Kiểm thử phần dùng chung của chương trình trực tuyến (suricata/anomaly/common.py): đọc eve.json theo kiểu tail, danh sách
loại trừ, mức ưu tiên, ngưỡng theo phân vị, chấm điểm và ghi cảnh báo cho Wazuh."""
import json

import numpy as np
import pytest
from sklearn.ensemble import IsolationForest as SkIF

import common


# ---- Đọc eve.json ----
def test_tail_giu_dong_ghi_do_va_doc_lai_khi_xoay_vong(tmp_path):
    p = tmp_path / "eve.json"
    p.write_bytes(b'{"a":1}\n{"b":2}\n{"c":')
    st = {"pos": 0, "tail": b""}
    assert common._tail_lines(str(p), st) == ['{"a":1}', '{"b":2}']
    with open(p, "ab") as f:
        f.write(b'3}\n')
    assert common._tail_lines(str(p), st) == ['{"c":3}']             # ghép phần ghi dở của vòng trước
    p.write_bytes(b'{"d":4}\n')                                       # tệp bị xoay vòng, nhỏ hơn vị trí đã đọc
    assert common._tail_lines(str(p), st) == ['{"d":4}']
    assert common._tail_lines(str(tmp_path / "khong_co.json"), {"pos": 0, "tail": b""}) == []


def test_tail_start_va_doc_lai_luc_khoi_dong(tmp_path):
    p = tmp_path / "eve.json"
    dong = [json.dumps({"i": i}) for i in range(100)]
    p.write_text("\n".join(dong) + "\n", encoding="utf-8", newline="\n")
    assert common._tail_start(str(p))["pos"] == p.stat().st_size      # trực tuyến: chỉ đọc sự kiện mới
    lines, st = common._tail_warm(str(p), max_bytes=200)
    assert lines and lines[-1] == dong[-1]
    assert all(json.loads(x) for x in lines)                          # bỏ dòng đầu bị cắt giữa chừng
    assert st["pos"] == p.stat().st_size


# ---- Danh sách loại trừ (BR-09) ----
def test_doc_danh_sach_loai_tru(tmp_path, capsys):
    p = tmp_path / "whitelist.txt"
    p.write_text("﻿203.0.113.7   # máy cập nhật\n198.51.100.0/24\n\n# ghi chú\nkhong-phai-ip\n", encoding="utf-8")
    ips, nets = common._load_whitelist(str(p))
    assert ips == {"203.0.113.7"}
    assert [str(n) for n in nets] == ["198.51.100.0/24"]
    assert "bỏ qua dòng" in capsys.readouterr().out
    assert common._load_whitelist(str(tmp_path / "khong_co.txt")) == (set(), [])


# ---- Mức ưu tiên (BR-02) và ngưỡng ----
def test_muc_uu_tien():
    thr = 0.6
    assert common._severity(thr + 0.15 * (1 - thr) + 1e-9, thr) == "high"
    assert common._severity(thr + 0.1 * (1 - thr), thr) == "medium"
    assert common._severity(0.75, None) == "high" and common._severity(0.6, None) == "medium"


def test_nguong_theo_phan_vi():
    m = {"thr": 0.61, "s_sk": np.linspace(0, 1, 10_001)}
    assert common._thr_q(m, None) == 0.61                             # không tinh chỉnh: dùng ngưỡng đã chốt
    assert common._thr_q(m, 0.003) == pytest.approx(0.997)
    assert common._thr_q({"thr": 0.5}, 0.01) == 0.5                   # model cũ không lưu s_sk


# ---- Chấm điểm và kiểm tra miền ----
def test_cham_diem_bang_mo_hinh_scikit_learn():
    rng = np.random.default_rng(0)
    X = rng.normal(size=(500, 4))
    mu, sd = X.mean(0), X.std(0)
    iso = SkIF(n_estimators=50, random_state=0).fit(((X - mu) / sd)[:, [0, 2]])
    m = {"iso": iso, "mu": mu[[0, 2]], "sd": sd[[0, 2]], "idx": [0, 2]}
    s = common._score(m, X)
    assert s.shape == (500,) and np.all((s > 0) & (s < 1))
    assert common._score(m, np.empty((0, 4))).size == 0


def test_chon_cot_va_kiem_tra_mien():
    feats = ["a", "b", "c"]
    m = common._chon_cot({"feats": ["c", "a"], "feats_all": feats}, feats, "thử")
    assert m["idx"] == [2, 0]
    with pytest.raises(SystemExit):
        common._chon_cot({"feats": ["a"], "feats_all": ["a", "x"]}, feats, "thử")
    mq = {"guard_idx": [1], "guard_val": np.array([0.0])}
    assert common._ngoai_mien(mq, [[1, 0, 1], [1, 2, 1]]).tolist() == [False, True]
    assert common._ngoai_mien({}, [[1, 0, 1]]) is None


# ---- Ghi cảnh báo cho Wazuh ----
def test_ghi_canh_bao_jsonl(tmp_path, monkeypatch):
    log = tmp_path / "anomaly_alerts.jsonl"
    monkeypatch.setattr(common, "ALERT_LOG", str(log))
    common._emit({"module": "anomaly_if_rt", "src_ip": "203.0.113.5", "dest_ip": "192.168.10.10", "score": 0.9,
                  "thr": 0.6, "reasons": [["log_peak_cpm", 7.25], ["frac_incomplete", 3.0]],
                  "ten_hanh_vi": "Dò đăng nhập"})
    rec = json.loads(log.read_text(encoding="utf-8").strip())        # tệp luôn là UTF-8, kể cả trên Windows (lỗi đã sửa 07/12)
    assert rec["ten_hanh_vi"] == "Dò đăng nhập"
    assert rec["srcip"] == "203.0.113.5" and rec["dstip"] == "192.168.10.10"   # tên trường theo quy ước Wazuh
    assert "src_ip" not in rec and "reasons" not in rec and "thr" not in rec   # không ghi mảng lồng, không lộ ngưỡng
    assert rec["why"] == "log_peak_cpm(+7.2), frac_incomplete(+3.0)"
    assert rec["severity"] == "high"
