"""su_co.py: lớp đứng sau Isolation Forest của Behavior-IF, dùng chung cho anomaly.py (runtime) và behavior_features.py
(notebook) để hai bên cùng một logic. Lớp này không tự phát cảnh báo: chỉ xét những cửa sổ IF đã gắn cờ.

phan_loai(): gán loại hành vi, kỹ thuật ATT&CK và mức tin cậy cho một cửa sổ bị gắn cờ, theo bằng chứng của chính cửa sổ đó
  (đại lượng so với tham chiếu bình thường của chiều đó, cổng đích, vùng hai đầu). Mức tin cậy là mức của quy tắc, không
  phải xác nhận tấn công:
    xac_nhan  bằng chứng chính của loại hành vi và ít nhất một bằng chứng hành vi độc lập đi kèm (chỉ có ở dò quét, dò
              đăng nhập, làm ngập: dịch vụ chưa gặp là ngữ cảnh, không nâng lượt truyền dữ liệu lớn lên mức này, vì lượt tải
              lớn từ dịch vụ ít gặp vẫn thường gặp ở lưu lượng hợp lệ, như phần kiểm định cho thấy);
    suy_luan  chỉ có bằng chứng chính;
    thap      chỉ có ngữ cảnh (dịch vụ chưa gặp, truy cập web dồn dập), kỹ thuật là danh sách ứng viên hoặc không có;
    chua_du   không có bằng chứng của loại nào.
xet(): chính sách sự cố theo cặp máy, trả trạng thái báo (hoặc None khi chỉ cộng dồn) và có phát tín hiệu chặn hay không.
"""
import functools, ipaddress, math, os

# Vùng mạng của lab: máy nạn nhân (được bảo vệ) và vùng quản trị; còn lại là vùng ngoài. Dùng chung cho runtime và notebook.
VICTIM_NETS = [ipaddress.ip_network("192.168.10.0/24")]
MGMT_NETS = [ipaddress.ip_network("192.168.20.0/24")]


@functools.lru_cache(maxsize=65536)
def zone(ip):
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return "ext"
    if any(a in n for n in VICTIM_NETS): return "victim"
    if any(a in n for n in MGMT_NETS): return "mgmt"
    return "ext"


# Dịch vụ công khai: dịch vụ của vùng nạn nhân mở cho người dùng bên ngoài, khai báo ở dich_vu_cong_khai.txt cạnh tệp này
# (hoặc đường dẫn trong ANOMALY_CONG_KHAI), mỗi dòng "giao thức cổng". Kết nối từ vùng ngoài tới dịch vụ công khai được tra độ
# hiếm theo khóa chiều vào phổ biến nhất của lưu lượng nền: khi vận hành thật, lưu lượng hợp lệ tới dịch vụ đã công khai có sẵn
# trong lưu lượng nền. Lưu lượng nền của lab chỉ có kết nối từ ngoài tới cổng 80, nên các dịch vụ dựng thêm cho thực nghiệm
# khai thác lỗ hổng (30/11) nếu không khai báo sẽ hiếm tối đa với mọi kết nối, kể cả request bình thường. Dùng chung cho
# runtime và notebook; không có tệp thì không đổi gì.
def doc_cong_khai(path):
    ds = set()
    try:
        with open(path, encoding="utf-8") as f:
            for dong in f:
                p = dong.split("#", 1)[0].split()
                if len(p) == 2 and p[1].isdigit():
                    ds.add(f"{p[0].upper()}|{int(p[1])}")
    except FileNotFoundError:
        pass
    return frozenset(ds)


CONG_KHAI = doc_cong_khai(os.environ.get("ANOMALY_CONG_KHAI")
                          or os.path.join(os.path.dirname(os.path.abspath(__file__)), "dich_vu_cong_khai.txt"))


def khoa_do_hiem(key, rar_counts, cong_khai=None):
    """Khóa dùng để tra bảng độ hiếm (khóa dịch vụ: chiều|vùng đầu kia|giao thức|cổng). Kết nối từ vùng ngoài tới dịch vụ công
    khai tra theo khóa chiều vào từ vùng ngoài có số lượt lớn nhất trong bảng đếm; mọi khóa khác giữ nguyên."""
    ck = CONG_KHAI if cong_khai is None else cong_khai
    if not ck or not key.startswith("in|ext|") or key[len("in|ext|"):] not in ck:
        return key
    vao = [(n, k) for k, n in rar_counts.items() if k.startswith("in|ext|")]
    return max(vao)[1] if vao else key

FEATS = ["log_n_conn", "sqrt_mb_out", "sqrt_mb_in", "frac_out", "log_throughput",
         "log_peak_cpm", "periodicity", "uniformity", "log_n_ports", "frac_incomplete", "svc_rarity"]
AUTH_PORTS = {21, 22, 23, 110, 143, 389, 445, 636, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 5985, 5986}
WEB_PORTS = {80, 443, 8080, 8443}
Z_MANH = 2.0            # lệch mạnh so với tham chiếu: z > 2 (cùng mốc mà nhãn cũ dùng)
SCAN_PORTS = 6          # dò quét: chạm từ 6 cổng đích
SCAN_PORTS_RONG = 20    # từ 20 cổng đích tự nó là bằng chứng đi kèm
BRUTE_MIN_CONN = 3      # dò đăng nhập: từ 3 kết nối tới cùng một dịch vụ xác thực trong cửa sổ
FLOOD_MIN_CPM = 100     # làm ngập: đỉnh từ 100 kết nối mỗi phút (mốc tuyệt đối, cùng với z > 2 so với nền)
BYTE_NHO = 1000         # kết nối gần như không có payload
MUC = {"chua_du": 0, "thap": 1, "suy_luan": 2, "xac_nhan": 3}
CHAN_DUOC = ("brute", "flood")   # loại hành vi được chặn tự động khi ở mức xac_nhan và bên khởi tạo ở vùng ngoài

TEN = {
    "scan": "Dò quét dịch vụ", "brute": "Dò đăng nhập", "flood": "Làm ngập dịch vụ",
    "dos_ra": "Làm ngập từ máy nạn nhân ra ngoài", "exfil": "Rút dữ liệu ra ngoài", "ingress": "Tải tệp về máy",
    "c2": "Kênh điều khiển theo nhịp", "noi_bo": "Truyền dữ liệu bất thường tới vùng quản trị",
    "web_burst": "Truy cập web dồn dập (công cụ tự động)", "dich_vu_moi": "Kết nối tới dịch vụ chưa gặp",
    "chua_ro": "Bất thường, chưa đủ dấu hiệu để xác định loại hành vi",
}


def _z(x, med, scale):
    out = {}
    for i, f in enumerate(FEATS):
        s = float(scale[i]); s = s if s >= 1e-9 else 1.0
        out[f] = max(-50.0, min(50.0, (float(x[i]) - float(med[i])) / s))
    return out


def phan_loai(x, med, scale, huong, zone_src, zone_dst, dport_top, n_top):
    """x: 11 đại lượng theo FEATS; med, scale: của tham chiếu chiều huong ("out" hoặc "in"); n_top: số kết nối nhiều nhất
    tới một cổng đích trong cửa sổ. Trả dict loai, ky_thuat (mã, danh sách ứng viên hoặc None), tin_cay, bang_chung."""
    z = _z(x, med, scale)
    v = dict(zip(FEATS, (float(a) for a in x)))
    n_conn = math.expm1(v["log_n_conn"])
    n_ports = int(round(math.expm1(v["log_n_ports"])))
    peak = math.expm1(v["log_peak_cpm"])
    byte_kn = (v["sqrt_mb_out"] ** 2 + v["sqrt_mb_in"] ** 2) * 1e6 / max(n_conn, 1.0)
    dport_top, n_top = int(dport_top or 0), int(n_top or 0)
    ngoai = zone_src == "ext"
    hiem = z["svc_rarity"] > Z_MANH
    bc = []

    def kq(loai, tin_cay, ky_thuat):
        return {"loai": loai, "ky_thuat": ky_thuat, "tin_cay": tin_cay, "bang_chung": bc}

    if n_ports >= SCAN_PORTS:
        bc.append(f"chạm {n_ports} cổng đích")
        kem = [s for c, s in ((z["log_peak_cpm"] > Z_MANH, "kết nối dồn dập"),
                              (z["frac_incomplete"] > Z_MANH, "nhiều kết nối dang dở"),
                              (n_ports >= SCAN_PORTS_RONG, "phủ rộng dải cổng")) if c]
        bc.extend(kem)
        return kq("scan", "xac_nhan" if kem else "suy_luan", "T1595" if ngoai else "T1046")
    if dport_top in AUTH_PORTS and n_top >= BRUTE_MIN_CONN:
        bc.append(f"{n_top} kết nối tới dịch vụ xác thực cổng {dport_top}")
        kem = [s for c, s in ((z["uniformity"] > Z_MANH, "kích thước các phiên gần như giống nhau"),
                              (z["periodicity"] > Z_MANH, "các lần thử cách đều nhau"),
                              (z["log_peak_cpm"] > Z_MANH, "tần suất kết nối cao bất thường")) if c]
        bc.extend(kem)
        return kq("brute", "xac_nhan" if kem else "suy_luan", "T1110")
    if z["log_peak_cpm"] > Z_MANH and peak >= FLOOD_MIN_CPM:
        bc.append(f"đỉnh {int(peak)} kết nối mỗi phút")
        kem = [s for c, s in ((z["frac_incomplete"] > Z_MANH, "nhiều kết nối không hoàn tất bắt tay"),
                              (byte_kn < BYTE_NHO, "kết nối gần như không có dữ liệu")) if c]
        bc.extend(kem)
        if huong == "in":
            return kq("flood", "xac_nhan" if kem else "suy_luan", "T1499")
        return kq("dos_ra", "xac_nhan" if kem else "suy_luan", "T1498")
    if huong == "out":
        if z["sqrt_mb_out"] > Z_MANH and v["frac_out"] >= 0.5:
            bc.append(f"gửi đi {v['sqrt_mb_out'] ** 2:.1f} MB")
            if zone_dst == "mgmt":
                return kq("noi_bo", "thap", None)
            if hiem: bc.append("dịch vụ đích chưa gặp ở lưu lượng nền")
            return kq("exfil", "suy_luan", "T1048")
        if z["sqrt_mb_in"] > Z_MANH and v["frac_out"] < 0.5:
            bc.append(f"nhận về {v['sqrt_mb_in'] ** 2:.1f} MB")
            if zone_dst == "mgmt":
                return kq("noi_bo", "thap", None)
            if hiem: bc.append("dịch vụ nguồn tải chưa gặp ở lưu lượng nền")
            return kq("ingress", "suy_luan", "T1105")
        if hiem and n_top >= 3 and (z["periodicity"] > Z_MANH or z["uniformity"] > Z_MANH):
            bc.append("kết nối lặp đều tới dịch vụ chưa gặp")
            return kq("c2", "suy_luan", "T1071")
        if hiem:
            bc.append("dịch vụ đích chưa gặp ở lưu lượng nền")
            return kq("dich_vu_moi", "thap", ["T1071"] if zone_dst == "ext" else None)
        return kq("chua_ro", "chua_du", None)
    if dport_top in WEB_PORTS and z["log_peak_cpm"] > Z_MANH:
        bc.append(f"đỉnh {int(peak)} kết nối mỗi phút tới cổng web {dport_top}")
        return kq("web_burst", "thap", ["T1190", "T1595", "T1110"])
    if hiem:
        bc.append("dịch vụ đích chưa gặp ở lưu lượng nền chiều vào")
        return kq("dich_vu_moi", "thap", None)
    return kq("chua_ro", "chua_du", None)


def chan_duoc(pl, zone_src):
    return pl["loai"] in CHAN_DUOC and pl["tin_cay"] == "xac_nhan" and zone_src == "ext"


def xet(ep, cap, ws, sev, pl, quiet, tai_dien_s, nhac_chan_s, chan, cua_so_moi=True):
    """Chính sách sự cố của một cặp máy (cap). ws: đầu cửa sổ; sev: medium hoặc high; pl: kết quả phan_loai; chan: cửa sổ
    đủ điều kiện chặn (chan_duoc). cua_so_moi=False: cửa sổ đã gắn cờ, được xét lại khi có thêm luồng.
    Mở sự cố mới khi cặp đã yên quá quiet giây. Trong sự cố, báo lại khi:
      escalated    mức độ tăng lên high;
      new_behavior xuất hiện loại hành vi chưa có trong sự cố (loại có tin cậy từ "thap" trở lên);
      confirmed    một loại đã có lần đầu đạt mức xac_nhan;
      recurrence   cửa sổ mới sau ít nhất tai_dien_s giây không có cửa sổ bị gắn cờ (lượt lặp lại trên cùng cặp);
      ongoing      sự cố đủ điều kiện chặn vẫn tiếp diễn sau nhac_chan_s giây kể từ lần phát tín hiệu chặn trước.
    Trả (trạng thái hoặc None, sự cố, có phát tín hiệu chặn)."""
    loai, muc = pl["loai"], MUC[pl["tin_cay"]]
    e = ep.get(cap)
    if e is None or ws - e["last"] > quiet:
        e = ep[cap] = {"start": ws, "last": ws, "n": 1, "sev": sev, "loai": {loai: muc} if muc >= 1 else {},
                       "t_chan": ws if chan else None}
        return "new", e, chan
    yen = ws - e["last"] if cua_so_moi else 0.0
    if cua_so_moi: e["n"] += 1
    e["last"] = max(e["last"], ws)
    cu = e["loai"].get(loai)
    if sev == "high" and e["sev"] != "high": state = "escalated"
    elif muc >= 1 and cu is None: state = "new_behavior"
    elif muc == 3 and cu is not None and cu < 3: state = "confirmed"
    elif tai_dien_s > 0 and yen >= tai_dien_s: state = "recurrence"
    elif chan and nhac_chan_s > 0 and e.get("t_chan") is not None and ws - e["t_chan"] >= nhac_chan_s: state = "ongoing"
    else: state = None
    if muc >= 1: e["loai"][loai] = max(muc, cu or 0)
    if sev == "high": e["sev"] = "high"
    phat_chan = bool(chan and state is not None)          # mọi cảnh báo của cửa sổ đủ điều kiện chặn đều mang tín hiệu chặn
    if phat_chan:
        e["t_chan"] = ws if e.get("t_chan") is None else max(e["t_chan"], ws)
    return state, e, phat_chan


# ---- Web-App IF: loại tấn công web và sự cố theo (nguồn, máy chủ web) ----
# Đặc trưng từ vựng nghiêng về một loại payload; n_kw, n_paren gặp ở cả SQL, JavaScript và lệnh hệ thống nên chỉ cho "inj".
WEB_VOTE = {"n_angle": "xss", "n_squote": "sqli", "n_punct_inj": "cmdi", "n_kw": "inj", "n_paren": "inj"}
WEB_SIG = 3.0
TEN_WEB = {"sqli": "Tiêm mã SQL (SQLi)", "xss": "Tiêm mã kịch bản (XSS)", "cmdi": "Tiêm lệnh hệ thống",
           "inj": "Tiêm mã (SQL, XSS hoặc lệnh)", "path": "Lùi thư mục (path traversal)",
           "web": "Giá trị tham số bất thường"}


_LUI = ("../", "..\\", "%2e%2e", "..%2f", "..%5c")


def phan_loai_web(reasons, oor="", don_vi=""):
    """reasons: [[đại lượng, z], ...] của giá trị bị gắn cờ (explain); oor: đại lượng nằm ngoài miền huấn luyện (kiểm tra
    miền); don_vi: chuỗi đã chấm. Loại: lùi thư mục khi chuỗi có đoạn lùi thư mục; XSS khi có dấu < mà giá trị huấn luyện của
    trường không bao giờ có (n_angle ngoài miền); còn lại theo đại lượng đặc thù lệch nhất (z >= 3). Tin cậy: xac_nhan khi có
    từ hai bằng chứng (hai đại lượng đặc thù lệch mạnh, hoặc một đại lượng kèm giá trị ngoài miền huấn luyện); suy_luan khi có
    một; thap khi chỉ lệch ở đại lượng chung (độ dài, entropy...)."""
    S = [(f, float(z)) for f, z in reasons if f in WEB_VOTE and float(z) >= WEB_SIG]
    bc = [f"{f} lệch {z:+.1f}" for f, z in S]
    ngoai = [f for f in str(oor or "").split(",") if f]
    if ngoai:
        bc.append(f"ngoài miền huấn luyện ở {','.join(ngoai)}")
    lui = any(x in str(don_vi or "").lower() for x in _LUI)
    if lui:
        bc.append("có đoạn lùi thư mục")
    n_bc = len(S) + bool(ngoai) + lui
    tin = "xac_nhan" if n_bc >= 2 else ("suy_luan" if n_bc == 1 else "thap")
    if lui:
        return {"loai": "path", "tin_cay": tin, "bang_chung": bc}
    if "n_angle" in ngoai:
        return {"loai": "xss", "tin_cay": tin, "bang_chung": bc}
    if not S:
        return {"loai": "web", "tin_cay": "suy_luan" if ngoai else "thap", "bang_chung": bc or ["giá trị lệch khỏi nền"]}
    return {"loai": WEB_VOTE[max(S, key=lambda x: x[1])[0]], "tin_cay": tin, "bang_chung": bc}


def xet_web(ep, key, t, sev, pl, quiet, tai_dien_s, ar_n, ar_tf, nhac_chan_s, ngoai, so_gia_tri=1, chi_dem=False):
    """Chính sách sự cố web của một (nguồn, máy chủ web): new khi yên quá quiet giây; escalated, new_behavior (loại tấn công
    mới), confirmed (lần đầu đạt xac_nhan), recurrence (sau tai_dien_s giây yên) như Behavior-IF. Tín hiệu chặn khi nguồn ở
    vùng ngoài và sự cố có từ ar_n giá trị bị gắn cờ trong ar_tf giây; lần đầu mang trạng thái blocked (lên thẻ), các lần nhắc
    sau nhac_chan_s giây mang trạng thái ongoing (chỉ chặn, không lên thẻ), nếu không có lý do báo khác. Trả (trạng thái hoặc
    None, sự cố, có tín hiệu chặn).
    Mỗi lần gọi là một request: sev, pl của giá trị đại diện, so_gia_tri là số giá trị bị gắn cờ của request, đều được đếm cho
    tín hiệu chặn. chi_dem: phần còn lại của một request đã xét (POST có chuỗi truy vấn và thân ở hai event của Suricata), chỉ
    đếm giá trị cho tín hiệu chặn, không đổi loại, mức hay số request của sự cố. Mặc định (1, False) cho đúng hành vi trước
    30/11, khi mỗi giá trị bị gắn cờ được xét riêng."""
    loai, muc = pl["loai"], MUC[pl["tin_cay"]]
    e = ep.get(key)
    if chi_dem and e is not None and t - e["last"] <= quiet:
        e["last"] = max(e["last"], t); e["ts"].extend([t] * so_gia_tri)
        state = None
    elif e is None or t - e["last"] > quiet:
        e = ep[key] = {"start": t, "last": t, "n": 1, "sev": sev, "loai": {loai: muc}, "ts": [t] * so_gia_tri, "t_chan": None}
        state = "new"
    else:
        yen = t - e["last"]
        e["n"] += 1; e["last"] = max(e["last"], t); e["ts"].extend([t] * so_gia_tri)
        cu = e["loai"].get(loai)
        if sev == "high" and e["sev"] != "high": state = "escalated"
        elif cu is None: state = "new_behavior"
        elif muc == 3 and cu < 3: state = "confirmed"
        elif tai_dien_s > 0 and yen >= tai_dien_s: state = "recurrence"
        else: state = None
        e["loai"][loai] = max(muc, cu or 0)
        if sev == "high": e["sev"] = "high"
    e["ts"] = [x for x in e["ts"] if t - x <= ar_tf]
    chan = bool(ngoai and len(e["ts"]) >= ar_n and (e["t_chan"] is None or t - e["t_chan"] >= nhac_chan_s))
    if chan:
        if state is None:
            state = "blocked" if e["t_chan"] is None else "ongoing"   # lần chặn đầu của sự cố lên thẻ, lần nhắc thì không
        e["t_chan"] = t
    return state, e, chan
