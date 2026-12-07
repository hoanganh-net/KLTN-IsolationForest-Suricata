"""Kiểm thử phần không phụ thuộc dữ liệu thật của Behavior-IF (behavior_features.py): cột của hai tham chiếu, lịch chấm
cửa sổ, huấn luyện và chấm điểm trên dữ liệu tự sinh, mức ưu tiên, độ hiếm dịch vụ."""
import math

import numpy as np
import pandas as pd
import pytest

import behavior_features as bf
import common
import triage


def test_cot_cua_hai_tham_chieu():
    assert bf.FEATS == triage.FEATS                                   # notebook và lớp phân loại cùng 11 đại lượng
    assert len(bf.FEATS_RT["out"]) == 7 and len(bf.FEATS_RT["in"]) == 5
    for huong in ("out", "in"):
        assert [bf.FEATS[i] for i in bf.IDX_RT[huong]] == bf.FEATS_RT[huong]
    phu = {"log_n_conn", "frac_out", "periodicity", "uniformity"}       # đại lượng bổ trợ, không vào rừng
    assert phu.isdisjoint(bf.FEATS_RT["out"]) and phu.isdisjoint(bf.FEATS_RT["in"])
    assert bf.PSI == {"out": 65536, "in": 1024}


def test_cua_so_30_giay_truot_15_giay():
    assert bf.CUA_SO == {"out": (0.5, 0.25), "in": (0.5, 0.25)}


def test_lich_cham_cua_so():
    taus = bf.taus_cua("out")
    assert taus[-1] == 30 + bf.RT_DELAY_S                             # lần cuối là lúc cửa sổ chốt
    assert np.all(np.diff(taus[:-1]) == math.gcd(bf.RT_STEP_S, 15))
    chi_so = bf.lan_cham(taus, off=0)
    assert taus[chi_so].tolist() == list(range(10, 101, 10)) + [105]  # mỗi 10 giây khi còn mở, cộng lần chốt
    lech = taus[bf.lan_cham(taus, off=15)]                            # lưới lệch 15 giây vẫn rơi đúng nhịp 10 giây
    assert all((t + 15) % 10 == 0 for t in lech[:-1])


@pytest.mark.parametrize("thr", [0.45, 0.5795, 0.62])
def test_muc_do_khop_runtime(thr):
    diem = np.linspace(thr, 1.0, 200)
    nb = bf.muc_do(diem, thr)
    rt = np.array([common._severity(float(s), thr) for s in diem])
    assert np.array_equal(nb, rt)
    assert bf.muc_do([thr + 0.15 * (1 - thr) + 1e-9], thr)[0] == "high"
    assert bf.muc_do([thr + 0.14 * (1 - thr)], thr)[0] == "medium"


def test_do_hiem_dich_vu():
    dem, tong = {"in|ext|TCP|80": 999}, 1000
    assert bf.rarity_of("in|ext|TCP|80", dem, tong) == pytest.approx(0.0, abs=1e-3)       # dịch vụ nền
    assert bf.rarity_of("in|ext|TCP|22", dem, tong) == pytest.approx(3.0, abs=1e-3)   # chưa gặp: hiếm nhất
    d = pd.DataFrame({"direction": ["in", "out"], "peer_zone": ["ext", "ext"], "proto": ["tcp", "udp"],
                      "dport": [80, 53]})
    assert bf.svc_keys(d).tolist() == ["in|ext|TCP|80", "out|ext|UDP|53"]


def test_huan_luyen_va_cham_tham_chieu():
    rng = np.random.default_rng(0)
    X = rng.normal(0, 1, size=(3000, len(bf.FEATS)))
    ref = bf.fit_ref(X, n_trees=50, max_samples=256, seed=0, idx=bf.IDX_RT["in"])
    assert ref["idx"] == bf.IDX_RT["in"]
    la = X[:5].copy()
    la[:, bf.FEATS.index("log_peak_cpm")] = 12.0                      # dồn dập và nhiều kết nối dang dở, như làm ngập
    la[:, bf.FEATS.index("frac_incomplete")] = 12.0
    for which, nen in (("own", ref["s_tr"]), ("sk", ref["s_sk"])):
        s = bf.score(ref, la, which)
        assert np.all((s > 0) & (s < 1))
        assert np.all(s > np.quantile(nen, 0.95))
    # cột không vào rừng không ảnh hưởng điểm
    khac = X[:5].copy()
    khac[:, bf.FEATS.index("periodicity")] = 99.0
    assert np.array_equal(bf.score(ref, X[:5], "sk"), bf.score(ref, khac, "sk"))
