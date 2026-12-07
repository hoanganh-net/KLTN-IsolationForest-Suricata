"""Kiểm thử trích chọn đặc trưng, tách đơn vị, kiểm tra miền, huấn luyện và chọn ngưỡng của Web-App IF
(web_features.py), trên chuỗi tự sinh."""
import string

import numpy as np
import pytest

import web_features as w


def dv(ten):
    return w.FEATS.index(ten)


# ---- Đặc trưng từ vựng ----
def test_vector_dac_trung_cua_chuoi_rong():
    assert w.feature_vector("") == [0.0] * len(w.FEATS)


def test_vector_dac_trung_cua_payload_sqli():
    v = w.feature_vector("' OR 1=1--")
    assert len(v) == len(w.FEATS) == 14
    assert v[dv("log_len")] == pytest.approx(np.log1p(10))
    assert v[dv("r_nonalnum")] == pytest.approx(0.6)          # ' khoảng trắng x2 = - -
    assert v[dv("r_digit")] == pytest.approx(0.2)
    assert v[dv("r_upper")] == pytest.approx(0.2)
    assert v[dv("n_squote")] == 1.0
    assert v[dv("n_kw")] == 2.0                               # OR và --
    assert v[dv("max_run_sym")] == 2.0


def test_vector_dac_trung_cua_payload_xss_va_lenh():
    v = w.feature_vector("<script>alert(1)</script>")
    assert v[dv("n_angle")] == 4.0 and v[dv("n_paren")] == 2.0 and v[dv("n_slash")] == 1.0
    c = w.feature_vector("a;cat /etc/passwd|nc x 1")
    assert c[dv("n_punct_inj")] == 2.0                        # ; và |
    assert w.feature_vector("%27%20OR")[dv("n_pct")] == 2.0


def test_entropy_va_chuoi_ky_hieu():
    assert w._entropy("aabb") == pytest.approx(1.0)
    assert w._entropy("abcd") == pytest.approx(2.0)
    assert w._max_run_symbol("ab--/*cd!") == 4


def test_cot_cua_hai_mo_hinh():
    assert w.FEATS_Q == w.FEATS_B + ["n_slash"]
    assert "n_angle" not in w.FEATS_Q and "n_pct" not in w.FEATS_Q   # chỉ dùng kiểm tra miền và diễn giải
    assert [w.FEATS[i] for i in w.IDX["q"]] == w.FEATS_Q


# ---- Tách giá trị tham số thành đơn vị ----
def test_url_hop_le_chi_lay_gia_tri_tham_so():
    assert w.expand_value("http://a.example.com/p?x=1&y=%3Cb%3E") == ["1", "<b>"]
    assert w.expand_value("https://a.example.com/#x") == ["https://a.example.com/#x"]   # có '#': chấm nguyên giá trị


def test_duong_dan_da_biet_khong_cham():
    assert w.expand_value("/wp/index.php", ["/wp/index.php"]) == []
    assert w.expand_value("/etc/../passwd", ["/etc/../passwd"]) == ["/etc/../passwd"]  # có '..': vẫn chấm


def test_giai_ma_mot_lan_giu_byte_0():
    assert w.decode_once("a%20b+c") == "a b c"
    assert w.decode_once("x%00y") == "x%00y"


def test_doan_ma_trong_van_ban_tu_do():
    assert w.doan_ma("xin chào ; cat /etc/passwd và ../../a anh/chị 22/02/2026") == ["/etc/passwd", "../../a"]


def test_the_duoc_phep_bi_bo_the_la_giu_lai():
    assert w.bo_the_duoc_phep("<b>đậm</b> <script>x</script>") == "đậm <script>x</script>"
    assert w.bo_the_duoc_phep('<a href="javascript:alert(1)">x</a>').startswith("<a href")


def test_dinh_tuyen_don_vi():
    td = {"known_paths": ["/wp/index.php"], "known_values": {"lang": {"vi", "en"}}}
    mh, ds = w.don_vi("comment", "chào <script>alert(1)</script> ; cat /etc/passwd", "POST", td)
    assert mh == "b" and ds[0][0] == "b"
    assert ("q", "<script>") in ds and ("t", "/etc/passwd") in ds
    assert w.don_vi("lang", "vi", "POST", td) == ("q", [])                # giá trị đã biết của trường ngắn
    assert w.don_vi("id", "1' OR 1=1", "GET", td) == ("q", [("q", "1' OR 1=1")])
    assert w.don_vi("next", "/wp/index.php", "GET", td) == ("q", [])


# ---- Kiểm tra miền ----
def test_kiem_tra_mien():
    td = {"hang_q": [dv("n_angle"), dv("n_pct")], "gt_hang_q": np.zeros(2)}
    X = w.ma_tran(["abc", "<b>", "a%20b"])
    assert w.ngoai_mien(X, td).tolist() == [False, True, True]
    assert not w.ngoai_mien(X, {"hang_q": [], "gt_hang_q": np.empty(0)}).any()
    assert w.kiem_mien("id", "x", "GET", td) and not w.kiem_mien("comment", "x", "POST", td)


def test_dac_trung_hang():
    X = w.ma_tran(["abc", "xyz", "q1"])
    hang, gt = w.dac_trung_hang(X)
    assert dv("n_angle") in hang and dv("log_len") not in hang
    assert np.all(gt == 0)


# ---- Huấn luyện, chấm điểm, chọn ngưỡng ----
def _gia_tri_binh_thuong(n, seed=0):
    """Giá trị tham số lành tự sinh: chữ, số, đôi khi có dấu gạch, chấm, @, khoảng trắng, phẩy, gạch chéo, ngoặc như dữ liệu thật."""
    rng = np.random.default_rng(seed)
    chu = list(string.ascii_letters + string.digits) * 6 + list("-._@ ,/()'+:;=")
    return ["".join(rng.choice(chu, size=rng.integers(2, 16))) for _ in range(n)]


def test_mo_hinh_cham_payload_cao_hon_nen():
    X = w.ma_tran(_gia_tri_binh_thuong(2000))
    m = w.fit_model(X, w.IDX["q"], n_trees=100, max_samples=256, seed=0)
    tc = w.ma_tran(["' UNION SELECT user,pass FROM users--", "../../../../etc/passwd", "1;cat /etc/shadow|nc"])
    for which, nen in (("own", m["s_tr"]), ("sk", m["s_sk"])):
        s = w.diem(m, tc, which)
        assert np.all(s > np.quantile(nen, 0.95))
    assert w.diem(m, np.empty((0, 14))).size == 0


def test_chon_nguong_lay_nac_lon_nhat_dat_fpr():
    model = {"s_tr": np.linspace(0, 1, 100_001), "s_sk": np.linspace(0, 1, 100_001)}
    s_val = np.linspace(0, 1, 100_000)                       # FPR của nấc q xấp xỉ q
    luoi = [0.0005, 0.001, 0.002, 0.003, 0.005]
    bang, sel = w.chon_nguong(model, s_val, np.array(["a"] * len(s_val)), luoi, fpr_max=0.002)
    assert sel["q"] == 0.002
    assert sel["thr"] == pytest.approx(0.998, abs=1e-6)
    assert len(bang) == len(luoi)
    _, khong = w.chon_nguong(model, s_val, np.array(["a"] * len(s_val)), luoi, fpr_max=0.0)
    assert khong is None
