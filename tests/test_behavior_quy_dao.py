"""Kiểm thử chuỗi đánh giá của Behavior-IF trong behavior_features.py trên luồng tự sinh: đọc tệp luồng kèm thời điểm tới,
dựng cửa sổ, quỹ đạo chấm khi cửa sổ còn mở, chọn ngưỡng theo số cảnh báo nhầm mỗi giờ, báo nhầm trên nền, độ trễ phát
hiện (chấm khi còn mở và chấm một lần lúc chốt), đổi sang giờ thật và bảng độ trễ theo hành vi.

Dữ liệu: vài khách ở vùng ngoài truy cập web của máy nạn nhân theo nhịp ngẫu nhiên (nền), cộng một lượt dò quét dồn dập
nhiều cổng từ một địa chỉ ngoài (tấn công). Mọi dữ liệu sinh với hạt giống cố định.
"""
import numpy as np
import pandas as pd
import pytest

import behavior_features as bf

T0 = 1_780_000_000            # mốc thời gian (giây) của dữ liệu tự sinh
WEB = "192.168.10.10"         # máy chủ web trong vùng nạn nhân
KHACH = [f"203.0.113.{i}" for i in range(1, 9)]
KE_TAN_CONG = "198.51.100.66"


def _iso(t):
    return pd.to_datetime(np.asarray(t, float), unit="s", utc=True).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")


def _bang(start, dur, src, dst, dport, bts, btc, state, run):
    start = np.asarray(start, float)
    n = len(start)
    d = pd.DataFrame({"start": _iso(start), "end": _iso(start + dur), "src": src, "dst": dst,
                      "dport": np.asarray(dport, "int64"), "proto": "TCP", "bytes_toserver": np.asarray(bts, "int64"),
                      "bytes_toclient": np.asarray(btc, "int64"), "tcp_state": state, "direction": "in",
                      "peer_zone": "ext", "run_id": run})
    d["_toi"] = start + np.asarray(dur, float) + 2.0          # luồng tới engine 2 giây sau khi kết thúc
    assert len(d) == n
    return d


def nen(t_bat_dau, gio, seed):
    """Lưu lượng web hợp lệ: mỗi khách mở kết nối tới cổng 80 cách nhau trung bình 40 giây."""
    rng = np.random.default_rng(seed)
    phan = []
    for ip in KHACH:
        t = t_bat_dau + np.cumsum(rng.exponential(40.0, size=int(gio * 3600 / 40 * 1.2)))
        t = t[t < t_bat_dau + gio * 3600]
        n = len(t)
        phan.append(_bang(t, rng.uniform(0.5, 3.0, n), ip, WEB, 80, rng.integers(300, 800, n),
                          rng.integers(2_000, 20_000, n), "closed", ""))
    return pd.concat(phan, ignore_index=True).sort_values("_toi", ignore_index=True)


def do_quet(t_bat_dau, run="r_scan"):
    """Một lượt dò quét: 60 cổng khác nhau trong 12 giây, kết nối dang dở, gần như không có payload."""
    t = t_bat_dau + np.arange(60) * 0.2
    cong = np.arange(1000, 1060)
    return _bang(t, np.zeros(60), KE_TAN_CONG, WEB, cong, np.full(60, 60), np.zeros(60), "syn_sent", run)


@pytest.fixture(scope="module")
def mo_hinh():
    """Tham chiếu chiều vào học trên 3 giờ nền, quỹ đạo kiểm định 2 giờ nền và quỹ đạo kiểm thử có một lượt dò quét."""
    hl = nen(T0, 3, seed=1)
    keys = bf.svc_keys(hl)
    rar_counts, rar_total = keys.value_counts().to_dict(), len(keys)
    W = bf.windows_nhanh(hl, rar_counts, rar_total, *bf.CUA_SO["in"])
    ref = bf.fit_ref(W[bf.FEATS].to_numpy(float), n_trees=60, max_samples=256, seed=0, idx=bf.IDX_RT["in"])
    kd = bf.cham_quy_dao(bf.quy_dao(nen(T0 + 4 * 3600, 2, seed=2), rar_counts, rar_total, "in"), ref)
    t_tc = T0 + 7 * 3600 + 1800
    kt = pd.concat([nen(T0 + 7 * 3600, 1, seed=3), do_quet(t_tc)], ignore_index=True)
    kt = bf.cham_quy_dao(bf.quy_dao(kt, rar_counts, rar_total, "in"), ref)
    return {"W": W, "ref": ref, "kd": kd, "kt": kt, "t_dau": {"r_scan": float(t_tc)}, "rar": (rar_counts, rar_total)}


def test_doc_luong_kem_thoi_diem_toi(tmp_path):
    d = nen(T0, 0.1, seed=5)[bf.COLS].reset_index(drop=True)
    d["flow_id"] = np.arange(1, len(d) + 1, dtype="uint64")
    d.to_csv(tmp_path / "flow.csv", index=False)
    tre = pd.DataFrame({"flow_id": d["flow_id"], "thu_tu": np.arange(len(d)), "ghi_us": np.arange(len(d)) * 1_000_000,
                        "toi_us": np.arange(len(d)) * 1_000_000 + 500_000})
    tre.loc[0, ["thu_tu", "ghi_us", "toi_us"]] = None                 # dòng không thuộc lab: không có thời điểm tới
    tre.to_csv(tmp_path / "flow_tre.csv", index=False)
    F, A = bf.doc_luong(tmp_path / "flow.csv", bf.COLS, tmp_path / "flow_tre.csv")
    assert len(F) == len(d) and len(A) == len(d) - 1
    assert np.isnan(F["_toi"].iloc[0]) and F["_toi"].iloc[1] == pytest.approx(1.5)
    tre.loc[1, "flow_id"] = 999_999                                    # lệch dòng giữa hai tệp phải bị phát hiện
    tre.to_csv(tmp_path / "flow_tre.csv", index=False)
    with pytest.raises(AssertionError):
        bf.doc_luong(tmp_path / "flow.csv", bf.COLS, tmp_path / "flow_tre.csv")


def test_cua_so_nhanh_va_gioi_han_thoi_diem_toi(mo_hinh):
    W = mo_hinh["W"]
    assert list(W.columns[-len(bf.FEATS):]) == bf.FEATS
    assert set(W["off"]) == {0, 15}                                    # hai lưới lệch nhau 15 giây
    assert (W["n_conn"] >= 1).all() and (W["dst"] == WEB).all()
    hl = nen(T0, 0.5, seed=7)
    rc = bf.svc_keys(hl).value_counts().to_dict()
    du = bf.windows_nhanh(hl, rc, len(hl), *bf.CUA_SO["in"])
    som = bf.windows_nhanh(hl, rc, len(hl), *bf.CUA_SO["in"], arrival=hl["_toi"].to_numpy(), delay_s=0)
    assert som["n_conn"].sum() < du["n_conn"].sum()                    # luồng tới sau lúc cửa sổ đóng bị bỏ


def test_top_dac_trung_rong():
    assert len(bf.top_dac_trung(np.empty((0, 3)), np.zeros(3), np.ones(3))) == 0


def test_quy_dao_kiem_dinh(mo_hinh):
    Q = mo_hinh["kd"]
    assert Q["huong"] == "in" and Q["gio"] > 1.5
    assert len(Q["s"]) == len(Q["r"]) == len(Q["X"]) and Q["X"].shape[1] == len(bf.FEATS)
    assert np.all(np.diff(Q["lo"]) > 0) and Q["lo"][0] == 0
    assert Q["dau"].empty                                              # không có lượt tấn công
    assert ((Q["k"] >= -1) & (Q["k"] < len(bf.FEATS))).all()


def test_chon_nguong_theo_canh_bao_nham_moi_gio(mo_hinh):
    q_grid = [0.0002, 0.001, 0.005, 0.01, 0.03]
    bang, sel, gio = bf.chon_nguong_rt(mo_hinh["ref"], mo_hinh["kd"], q_grid, fa_max=1.0)
    assert list(bang["SCORE_Q"]) == q_grid and gio == mo_hinh["kd"]["gio"]
    assert bang["Ngưỡng"].is_monotonic_decreasing                      # SCORE_Q lớn hơn thì ngưỡng thấp hơn
    assert bang["Cảnh báo nhầm/giờ"].is_monotonic_increasing
    assert sel is not None and sel["fa_h"] <= 1.0
    # nấc được chọn là nấc lớn nhất còn trong giới hạn: mọi nấc lớn hơn đều có từ 1 cảnh báo nhầm mỗi giờ trở lên
    # (cột của bảng làm tròn 2 chữ số nên so với 1.0 bằng >=)
    assert (bang.loc[bang["SCORE_Q"] > sel["q"], "Cảnh báo nhầm/giờ"] >= 1.0).all()
    nen_kd = bf.chi_so_nen(mo_hinh["kd"], sel["thr_sk"])
    assert nen_kd["cảnh báo nhầm/giờ"] <= 1.0 and nen_kd["cửa sổ bình thường"] > 0
    assert 0 <= nen_kd["FPR (%)"] <= 100 and nen_kd["giờ có lưu lượng"] >= 1


def test_phat_hien_do_quet_khi_cua_so_con_mo(mo_hinh):
    Q, t_dau = mo_hinh["kt"], mo_hinh["t_dau"]
    _, sel, _ = bf.chon_nguong_rt(mo_hinh["ref"], mo_hinh["kd"], [0.0002, 0.001, 0.005, 0.01, 0.03], 1.0)
    thr = sel["thr_sk"]
    lat, n_bao = bf.phat_hien(Q, thr, t_dau)
    assert "r_scan" in lat.index and 0 <= lat["r_scan"] <= 60          # báo trong vòng một phút từ lúc bắt đầu lượt
    assert n_bao.get("r_scan", 0) >= 1
    dong = bf.tre_khi_dong(Q, thr, t_dau)
    assert "r_scan" in dong.index and lat["r_scan"] <= dong["r_scan"]  # chấm khi còn mở không muộn hơn chấm lúc chốt
    st, ct = bf.bao_rt(Q, bf.vuot_nguong(Q, thr, cham_tiep=False), thr, chi_tiet=True)
    assert len(st) == len(ct) and set(ct.columns) == {"loai", "tin_cay", "ky_thuat", "chan"}
    assert "scan" in set(ct["loai"])
    # chỉ lấy lần vượt đầu tiên của mỗi cửa sổ khi không chấm tiếp, không xét lại
    dau = bf.vuot_nguong(Q, thr, cham_tiep=False, xet_lai=False)
    assert len(np.unique(Q["r"][dau])) == len(dau)


def test_doi_sang_gio_that_va_bang_do_tre(mo_hinh):
    A = pd.DataFrame({"thu_tu": [0, 1, 2, 3], "ghi_us": [10_000_000, 12_000_000, 11_000_000, 20_000_000],
                      "toi_us": [5_000_000, 6_000_000, 7_000_000, 8_000_000]})
    doi = bf.gio_that(A.iloc[:2], A.iloc[2:])
    assert doi([5.0, 7.0, 100.0]).tolist() == [10.0, 12.0, 20.0]         # giờ ghi lớn nhất tới bản ghi đó
    t_dau = pd.Series({"r1": 5.0, "r2": 6.0})
    lat = pd.Series({"r1": 2.0, "r2": 1.0})
    assert bf.tre_gio_that(lat, t_dau, doi).tolist() == [7.0, 6.0]
    runs = pd.DataFrame({"run_id": ["r1", "r2", "r3"], "behavior": ["scan_in", "scan_in", "brute_in"]})
    b = bf.bang_do_tre({"Khi còn mở": lat, "Lúc chốt": lat + 30}, runs, pd.Series({"r1": 2, "r2": 4}))
    assert list(b["Hành vi"][:len(bf.HV_THU_TU)]) == bf.HV_THU_TU and "brute_in" in set(b["Hành vi"])
    scan = b[b["Hành vi"] == "scan_in"].iloc[0]
    assert scan["Khi còn mở"] == "2/2, 2 s (2)" and scan["Lúc chốt"] == "2/2, 32 s (32)"
    assert scan["Cảnh báo mỗi lượt"] == "3 (2-4)"
    assert b[b["Hành vi"] == "brute_in"].iloc[0]["Khi còn mở"] == "0/1"
