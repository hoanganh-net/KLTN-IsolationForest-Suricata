"""Kiểm thử lớp phân loại và xử lý cảnh báo (suricata/anomaly/triage.py): gán loại hành vi, mức tin cậy, kỹ thuật
ATT&CK, điều kiện chặn và chính sách sự cố. Notebook và anomaly.py dùng chung tệp này."""
import math

import numpy as np
import pytest

import triage
from triage import (FEATS, chan_duoc, doc_cong_khai, khoa_do_hiem, phan_loai, phan_loai_web, xet, xet_web,
                    zone)

MED = np.zeros(len(FEATS))
SCALE = np.ones(len(FEATS))          # med = 0, scale = 1: z của mỗi đại lượng bằng chính giá trị của nó


def vec(**kw):
    x = np.zeros(len(FEATS))
    for k, v in kw.items():
        x[FEATS.index(k)] = v
    return x


def pl(x, huong="in", zs="ext", zd="victim", dport=0, n_top=0):
    return phan_loai(x, MED, SCALE, huong, zs, zd, dport, n_top)


# ---- Vùng mạng và dịch vụ công khai ----
@pytest.mark.parametrize("ip, vung", [("192.168.10.5", "victim"), ("192.168.20.3", "mgmt"), ("8.8.8.8", "ext"),
                                      ("khong-phai-ip", "ext"), (None, "ext")])
def test_zone(ip, vung):
    assert zone(ip) == vung


def test_doc_cong_khai(tmp_path):
    p = tmp_path / "dv.txt"
    p.write_text("tcp 8080   # web phụ\nudp 53\ndong sai\n# ghi chú\nTCP abc\n", encoding="utf-8")
    assert doc_cong_khai(str(p)) == frozenset({"TCP|8080", "UDP|53"})
    assert doc_cong_khai(str(tmp_path / "khong_co.txt")) == frozenset()


def test_khoa_do_hiem_dich_vu_cong_khai():
    dem = {"in|ext|TCP|80": 500, "in|ext|TCP|22": 3, "out|ext|TCP|443": 900}
    ck = frozenset({"TCP|8080"})
    assert khoa_do_hiem("in|ext|TCP|8080", dem, ck) == "in|ext|TCP|80"     # tra theo khóa chiều vào phổ biến nhất
    assert khoa_do_hiem("in|ext|TCP|22", dem, ck) == "in|ext|TCP|22"       # không công khai: giữ nguyên
    assert khoa_do_hiem("out|ext|TCP|8080", dem, ck) == "out|ext|TCP|8080"  # chiều ra: giữ nguyên
    assert khoa_do_hiem("in|ext|TCP|8080", dem, frozenset()) == "in|ext|TCP|8080"


# ---- Gán loại hành vi ----
def test_do_quet_tu_ngoai_va_tu_noi_bo():
    x = vec(log_n_ports=math.log1p(10))
    r = pl(x, zs="ext")
    assert (r["loai"], r["tin_cay"], r["ky_thuat"]) == ("scan", "suy_luan", "T1595")
    assert pl(x, huong="out", zs="victim", zd="mgmt")["ky_thuat"] == "T1046"


def test_do_quet_co_bang_chung_di_kem_thi_xac_nhan():
    r = pl(vec(log_n_ports=math.log1p(10), log_peak_cpm=3.0))
    assert r["tin_cay"] == "xac_nhan"
    assert any("dồn dập" in b for b in r["bang_chung"])


def test_do_dang_nhap():
    x = vec(log_n_ports=math.log1p(1), uniformity=3.0)
    r = pl(x, dport=22, n_top=5)
    assert (r["loai"], r["tin_cay"], r["ky_thuat"]) == ("brute", "xac_nhan", "T1110")
    # dưới số kết nối tối thiểu tới dịch vụ xác thực thì không gán dò đăng nhập
    assert pl(x, dport=22, n_top=triage.BRUTE_MIN_CONN - 1)["loai"] != "brute"


def test_lam_ngap_chieu_vao_va_chieu_ra():
    x = vec(log_peak_cpm=math.log1p(200), frac_incomplete=3.0, log_n_ports=math.log1p(1))
    r = pl(x, huong="in")
    assert (r["loai"], r["tin_cay"], r["ky_thuat"]) == ("flood", "xac_nhan", "T1499")
    assert pl(x, huong="out", zs="victim", zd="ext")["loai"] == "dos_ra"


def test_dinh_ket_noi_duoi_moc_tuyet_doi_khong_phai_lam_ngap():
    x = vec(log_peak_cpm=math.log1p(50), log_n_ports=math.log1p(1))      # z > 2 nhưng chỉ 50 kết nối mỗi phút
    assert pl(x, dport=80)["loai"] == "web_burst"


def test_truyen_du_lieu_chieu_ra():
    gui = vec(sqrt_mb_out=5.0, frac_out=0.9)
    assert pl(gui, huong="out", zs="victim", zd="ext")["ky_thuat"] == "T1048"
    assert pl(gui, huong="out", zs="victim", zd="mgmt")["loai"] == "noi_bo"
    nhan = vec(sqrt_mb_in=5.0, frac_out=0.1)
    assert pl(nhan, huong="out", zs="victim", zd="ext")["ky_thuat"] == "T1105"


def test_khong_co_bang_chung():
    r = pl(vec())
    assert (r["loai"], r["tin_cay"], r["ky_thuat"]) == ("chua_ro", "chua_du", None)


# ---- Điều kiện chặn (BR-05, BR-07) ----
def test_chi_chan_do_dang_nhap_lam_ngap_xac_nhan_tu_vung_ngoai():
    brute = pl(vec(log_n_ports=math.log1p(1), uniformity=3.0), dport=22, n_top=5)
    assert chan_duoc(brute, "ext")
    assert not chan_duoc(brute, "victim")
    assert not chan_duoc({"loai": "brute", "tin_cay": "suy_luan"}, "ext")
    scan = pl(vec(log_n_ports=math.log1p(30), log_peak_cpm=3.0))
    assert scan["tin_cay"] == "xac_nhan" and not chan_duoc(scan, "ext")   # dò quét chỉ cảnh báo


# ---- Chính sách sự cố Behavior-IF (BR-03) ----
def test_chuoi_trang_thai_su_co():
    ep, cap = {}, ("203.0.113.5", "192.168.10.10")
    scan = {"loai": "scan", "tin_cay": "suy_luan"}
    brute = {"loai": "brute", "tin_cay": "suy_luan"}
    brute3 = {"loai": "brute", "tin_cay": "xac_nhan"}
    goi = lambda ws, sev, p: xet(ep, cap, ws, sev, p, quiet=900, tai_dien_s=300, nhac_chan_s=15, chan=False)[0]
    assert goi(0, "medium", scan) == "new"
    assert goi(15, "medium", scan) is None            # gom im lặng
    assert goi(30, "high", scan) == "escalated"
    assert goi(45, "high", brute) == "new_behavior"
    assert goi(60, "high", brute3) == "confirmed"
    assert goi(400, "high", scan) == "recurrence"     # sau 340 giây yên lặng
    assert goi(2000, "medium", scan) == "new"         # quá 900 giây: sự cố mới


def test_nhac_chan_khi_hanh_vi_con_tiep_dien():
    ep, cap = {}, ("203.0.113.5", "192.168.10.10")
    p = {"loai": "brute", "tin_cay": "xac_nhan"}
    goi = lambda ws: xet(ep, cap, ws, "medium", p, quiet=900, tai_dien_s=300, nhac_chan_s=15, chan=True)
    st, _, chan = goi(0)
    assert (st, chan) == ("new", True)
    st, _, chan = goi(10)
    assert (st, chan) == (None, False)                # chưa hết hạn rule chặn
    st, e, chan = goi(20)
    assert (st, chan) == ("ongoing", True)
    assert e["t_chan"] == 20


# ---- Web-App IF ----
def test_phan_loai_web():
    r = phan_loai_web([["n_squote", 5.0], ["n_kw", 4.0]])
    assert (r["loai"], r["tin_cay"]) == ("sqli", "xac_nhan")
    r = phan_loai_web([["n_punct_inj", 6.0]])
    assert (r["loai"], r["tin_cay"]) == ("cmdi", "suy_luan")
    assert phan_loai_web([], don_vi="../../etc/passwd")["loai"] == "path"
    r = phan_loai_web([], oor="n_angle")
    assert (r["loai"], r["tin_cay"]) == ("xss", "suy_luan")
    r = phan_loai_web([["log_len", 9.0]])
    assert (r["loai"], r["tin_cay"]) == ("web", "thap")


def test_chan_web_sau_du_so_gia_tri_bi_gan_co():
    ep, key = {}, ("203.0.113.9", "192.168.10.20")
    p = {"loai": "sqli", "tin_cay": "suy_luan"}
    goi = lambda t, ngoai=True: xet_web(ep, key, t, "medium", p, quiet=900, tai_dien_s=300, ar_n=10, ar_tf=600,
                                        nhac_chan_s=15, ngoai=ngoai)
    trang_thai = [goi(t) for t in range(10)]
    assert trang_thai[0][0] == "new" and not any(c for _, _, c in trang_thai[:9])
    assert trang_thai[9][0] == "blocked" and trang_thai[9][2]          # giá trị thứ 10 trong 10 phút
    assert goi(12)[2] is False                                          # chưa tới lúc nhắc
    st, _, chan = goi(30)
    assert (st, chan) == ("ongoing", True)


def test_nguon_khong_o_vung_ngoai_khong_bi_chan():
    ep, key = {}, ("192.168.20.5", "192.168.10.20")
    p = {"loai": "sqli", "tin_cay": "suy_luan"}
    chan = [xet_web(ep, key, t, "medium", p, 900, 300, 10, 600, 15, ngoai=False)[2] for t in range(20)]
    assert not any(chan)
