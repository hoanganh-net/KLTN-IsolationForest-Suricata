"""Kiểm thử bản Isolation Forest tự cài (isolationforest.py) theo định nghĩa của Liu, Ting, Zhou (2008)."""
import math

import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import IsolationForest as SkIF

from isolationforest import (IsolationForest, IsolationTree, c_factor, c_factor_arr, explain, explain_str,
                             zscore)


def _du_lieu(seed=0, n=300, d=3, n_ngoai=6):
    rng = np.random.default_rng(seed)
    X = rng.normal(0, 1, size=(n, d))
    ngoai = rng.normal(0, 1, size=(n_ngoai, d)) * 0.5 + 9.0
    return np.vstack([X, ngoai]), n


# ---- c(n): độ dài đường đi trung bình kỳ vọng ----
def test_c_factor_gia_tri_bien():
    assert c_factor(0) == 0.0
    assert c_factor(1) == 0.0
    assert c_factor(2) == 1.0


def test_c_factor_dung_cong_thuc():
    for n in (3, 10, 256, 1024, 65536):
        mong_doi = 2 * (math.log(n - 1) + 0.5772156649015329) - 2 * (n - 1) / n
        assert c_factor(n) == pytest.approx(mong_doi, rel=1e-12)
    assert c_factor(256) == pytest.approx(10.2448, abs=1e-4)


def test_c_factor_arr_khop_c_factor():
    n = np.array([0, 1, 2, 3, 7, 256, 1024])
    assert np.allclose(c_factor_arr(n), [c_factor(int(x)) for x in n])


def test_c_factor_tang_dan():
    v = [c_factor(n) for n in range(2, 500)]
    assert all(b > a for a, b in zip(v, v[1:]))


# ---- Cây cô lập ----
def test_cay_co_lap_moi_diem_huan_luyen_toi_mot_la():
    X, _ = _du_lieu(n=64)
    cay = IsolationTree(height_limit=6, rng=np.random.default_rng(1)).fit(X)
    h = cay.path_length(X)
    assert h.shape == (len(X),)
    assert np.all(h >= 0)
    # độ sâu không vượt giới hạn chiều cao cộng phần hiệu chỉnh c(size) ở lá
    assert np.all(h <= 6 + c_factor(len(X)))


# ---- Rừng ----
def test_diem_nam_trong_khoang_0_1():
    X, _ = _du_lieu()
    s = IsolationForest(n_estimators=50, max_samples=128, random_state=0).fit(X).anomaly_score(X)
    assert s.shape == (len(X),)
    assert np.all((s > 0) & (s < 1))


def test_diem_ngoai_lai_cao_nhat():
    X, n = _du_lieu()
    s = IsolationForest(n_estimators=100, max_samples=256, random_state=0).fit(X).anomaly_score(X)
    top = set(np.argsort(-s)[:6])
    assert top == set(range(n, len(X)))
    assert s[n:].min() > 0.6 > np.median(s[:n])


def test_co_dinh_hat_giong_thi_tai_lap():
    X, _ = _du_lieu()
    a = IsolationForest(n_estimators=30, max_samples=64, random_state=7).fit(X).anomaly_score(X)
    b = IsolationForest(n_estimators=30, max_samples=64, random_state=7).fit(X).anomaly_score(X)
    assert np.array_equal(a, b)


def test_co_mau_con_va_gioi_han_chieu_cao():
    X, _ = _du_lieu(n=100, n_ngoai=0)
    f = IsolationForest(n_estimators=5, max_samples=256, random_state=0).fit(X)
    assert f._psi == 100                     # psi = min(max_samples, n)
    assert len(f.trees) == 5
    assert all(t.height_limit == math.ceil(math.log2(100)) for t in f.trees)


def test_cham_song_song_trung_tung_bit_voi_cham_tuan_tu():
    rng = np.random.default_rng(3)
    X = rng.normal(size=(60_000, 2))
    tuan_tu = IsolationForest(n_estimators=3, max_samples=64, random_state=1).fit(X[:500])
    song_song = IsolationForest(n_estimators=3, max_samples=64, random_state=1, n_jobs=2).fit(X[:500])
    assert np.array_equal(tuan_tu.anomaly_score(X), song_song.anomaly_score(X))


def test_xep_hang_khop_scikit_learn():
    """Bản tự cài và scikit-learn học cùng dữ liệu phải xếp hạng điểm gần như nhau (notebook dùng phép đối chiếu này)."""
    X, _ = _du_lieu(n=1000, n_ngoai=20)
    own = IsolationForest(n_estimators=200, max_samples=256, random_state=0).fit(X).anomaly_score(X)
    sk = -SkIF(n_estimators=200, max_samples=256, random_state=0).fit(X).score_samples(X)
    rho = pd.Series(own).corr(pd.Series(sk), method="spearman")
    assert rho > 0.95


# ---- Diễn giải: z-score bền vững ----
def test_zscore_thang_bang_0_thay_bang_1():
    z = zscore([3.0, 5.0], center=np.array([1.0, 5.0]), scale=np.array([0.0, 2.0]))
    assert np.allclose(z, [2.0, 0.0])


def test_explain_giam_dan_theo_do_lech_va_bo_lech_nho():
    ten = ["a", "b", "c", "d"]
    x = np.array([0.5, 10.0, -4.0, 2.0])
    kq = explain(x, center=np.zeros(4), scale=np.ones(4), feature_names=ten, k=3)
    assert [f for f, _ in kq] == ["b", "c", "d"]
    kq1 = explain(np.array([0.5, 0.2, 0, 0]), np.zeros(4), np.ones(4), ten)
    assert kq1 == []                          # |z| <= 1 không được nêu


def test_explain_chan_o_clip():
    kq = explain(np.array([1e6]), np.zeros(1), np.ones(1), ["x"], clip=50.0)
    assert kq == [["x", 50.0]]


def test_explain_str_dinh_dang():
    s = explain_str(np.array([3.0, -2.0]), np.zeros(2), np.ones(2), ["svc_rarity", "log_n_ports"])
    assert s == "svc_rarity(+3.0), log_n_ports(-2.0)"
