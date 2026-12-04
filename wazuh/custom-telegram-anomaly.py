# -*- coding: utf-8 -*-
# custom-telegram-anomaly.py: gửi cảnh báo của nhánh bất thường từ Wazuh sang Telegram (parse_mode=HTML).
# Wazuh truyền argv[1] = tệp alert, argv[2] = chat_id (<api_key>), argv[3] = bot token (<hook_url>).
# Thẻ: nguồn/đích, diễn giải z-score, loại hành vi và mức tin cậy do anomaly.py gán, kỹ thuật ATT&CK và
# Mitigations lấy từ attack_v20_playbook.json (không truy cập Internet). Giá trị tham số không đưa lên thẻ.

import sys, os, json, re, html
from datetime import datetime
from urllib.parse import urlsplit

try:
    import requests
except ImportError:
    print("Thieu module 'requests'")
    sys.exit(1)

LOG_FILE = "/var/ossec/logs/integrations.log"
ATTACK_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "attack_v20_playbook.json")

def log(msg):
    try:
        with open(LOG_FILE, "a") as f:
            f.write("{0} custom-telegram-anomaly: {1}\n".format(
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"), msg))
    except Exception:
        pass

def load_attack():
    try:
        with open(ATTACK_FILE, encoding="utf-8") as f:
            return json.load(f)
    except Exception as ex:
        log("Khong doc duoc {0}: {1} -> the chi ghi ma ky thuat, khong co Mitigations".format(ATTACK_FILE, ex))
        return None

ATTACK = load_attack()

# --- Tên mô-đun thân thiện ---
MODULE_NAME = {
    "anomaly_if_rt":    "Hành vi mạng (Behavior-IF)",
    "anomaly_web":      "Giá trị tham số (Web-Query)",
    "anomaly_web_body": "Văn bản tự do POST (Web-Body)",
}
# Mô-đun của cảnh báo hành vi (Behavior-IF): thẻ có thêm dòng cổng, cửa sổ và sự cố.
BEH_MODULES = ("anomaly_if_rt",)

# Trạng thái sự cố do anomaly.py --live ghi cho cảnh báo hành vi (gom các cửa sổ bất thường của cùng một cặp nguồn, đích).
EPISODE_VI = {
    "new":          "mới",
    "escalated":    "tăng mức độ",
    "new_behavior": "hành vi đổi dạng",
    "ongoing":      "vẫn tiếp diễn",
    "confirmed":    "đã đủ bằng chứng",
    "recurrence":   "tái diễn sau một khoảng yên",
    "blocked":      "đủ điều kiện chặn tự động",
}
# Mức tin cậy do anomaly.py (su_co.py) gán cho loại hành vi: mức của quy tắc theo số bằng chứng, không phải xác nhận tấn công.
TIN_CAY_VI = {
    "xac_nhan": "cao (bằng chứng chính và bằng chứng đi kèm)",
    "suy_luan": "trung bình (một bằng chứng chính)",
    "thap":     "thấp (chỉ có ngữ cảnh)",
    "chua_du":  "chưa đủ dấu hiệu",
}

def _ts(s):
    """'2026-10-11T00:15:00+07:00' -> '2026-10-11 00:15' (giờ theo múi giờ của máy chạy anomaly.py)."""
    return str(s)[:16].replace("T", " ")

def episode_line(data):
    """Dòng thời điểm cửa sổ và sự cố cho cảnh báo hành vi; rỗng nếu cảnh báo không có các trường này."""
    ws, st = data.get("window_start"), str(data.get("episode_state") or "")
    parts = []
    if ws:
        parts.append("🕒 <b>Cửa sổ</b> từ {0}".format(e(_ts(ws))))
    if st:
        s = "🔁 <b>Sự cố</b>: {0}".format(e(EPISODE_VI.get(st, st)))
        if st != "new" and data.get("episode_start"):
            s += ", bắt đầu {0}".format(e(_ts(data.get("episode_start"))))
        if data.get("episode_windows"):
            s += ", {0} cửa sổ bất thường".format(e(data.get("episode_windows")))
        parts.append(s)
    lat = _num(data.get("lat_s"))
    if data.get("module") == "anomaly_if_rt" and lat is not None and 0 <= lat <= 3600:
        # độ trễ đầu cuối khi chạy live: giờ phát cảnh báo trừ lúc bắt đầu của luồng sớm nhất trong cửa sổ
        parts.append("⚡ <b>Phát hiện</b> sau {0:.0f} giây kể từ luồng đầu tiên của cửa sổ".format(lat))
    elif data.get("module") == "anomaly_if_rt" and _num(data.get("t_det_s")) is not None:
        parts.append("⚡ <b>Phát hiện</b> sau {0:.0f} giây kể từ đầu cửa sổ".format(_num(data.get("t_det_s"))))
    return " | ".join(parts)

def web_time_line(data):
    """Dòng thời điểm và thời gian phát hiện cho cảnh báo web, cho tương đương cảnh báo hành vi; rỗng nếu cảnh báo
    không có các trường này."""
    parts = []
    rt = data.get("req_time")
    if rt:
        parts.append("🕒 <b>Thời điểm</b> {0}".format(e(_ts(rt))))
    lat = _num(data.get("lat_s"))
    if lat is not None and 0 <= lat <= 3600:
        parts.append("⚡ <b>Phát hiện</b> sau {0:.0f} giây kể từ khi request được ghi nhận".format(lat))
    return " | ".join(parts)

# --- Từ điển 1: diễn giải z-score sang tiếng Việt (11 đặc trưng hành vi + 13 đặc trưng từ vựng web) ---
ZSCORE_VI = {
    # Behavior-IF (flow)
    "log_n_conn":      "Số kết nối trong cửa sổ tăng bất thường.",
    "sqrt_mb_out":     "Khối lượng byte đẩy ra ngoài (upload) lớn bất thường.",
    "sqrt_mb_in":      "Khối lượng byte nhận vào (tải về) lớn bất thường.",
    "frac_out":        "Tỉ lệ byte đi ra chiếm ưu thế (thiên về gửi ra ngoài).",
    "log_throughput":  "Thông lượng (byte/giây) cao bất thường.",
    "log_peak_cpm":    "Kết nối dồn dập nhất trong một phút cao bất thường.",
    "periodicity":     "Giao tiếp lặp lại theo nhịp rất đều (dấu hiệu beacon).",
    "uniformity":      "Kích thước các kết nối gần như giống hệt nhau.",
    "log_n_ports":     "Số cổng đích khác nhau lớn bất thường (dấu hiệu quét).",
    "frac_incomplete": "Tỉ lệ kết nối dang dở (SYN không hoàn tất) cao bất thường.",
    "svc_rarity":      "Truy cập dịch vụ/cổng hiếm gặp so với lưu lượng nền.",
    # Web-App IF (giá trị tham số / văn bản tự do)
    "log_len":         "Độ dài giá trị tham số lớn bất thường.",
    "r_nonalnum":      "Tỉ lệ ký tự không phải chữ-số cao bất thường.",
    "r_digit":         "Tỉ lệ chữ số cao bất thường.",
    "r_upper":         "Tỉ lệ chữ hoa cao bất thường.",
    "entropy":         "Độ hỗn loạn ký tự (entropy) bất thường, nghi mã hóa hoặc làm rối.",
    "n_squote":        "Nhiều dấu nháy đơn ('), dấu hiệu tiêm SQL.",
    "n_dquote":        "Nhiều dấu nháy kép.",
    "n_angle":         "Nhiều dấu ngoặc nhọn (< >), dấu hiệu chèn thẻ/XSS.",
    "n_paren":         "Nhiều dấu ngoặc đơn ( ), dấu hiệu hàm/biểu thức.",
    "n_punct_inj":     "Nhiều ký tự tiêm đặc trưng (; | & ` $ ...).",
    "n_kw":            "Khớp nhiều từ khóa SQL/script độc hại.",
    "n_pct":           "Nhiều chuỗi mã hóa %HH (URL-encoding).",
    "max_run_sym":     "Chuỗi ký tự đặc biệt liền nhau dài bất thường.",
    "n_slash":         "Nhiều dấu gạch chéo (/ hoặc \\) bất thường, thường gặp ở đường dẫn tệp.",
}

# Chiều vào: byte đi ra là byte nguồn bên ngoài gửi vào máy chủ, byte nhận vào là byte máy chủ trả về.
ZSCORE_VI_IN = {
    "log_n_conn":      "Số kết nối từ nguồn bên ngoài trong cửa sổ tăng bất thường.",
    "sqrt_mb_out":     "Khối lượng byte nguồn bên ngoài gửi vào máy chủ lớn bất thường.",
    "sqrt_mb_in":      "Khối lượng byte máy chủ trả về cho nguồn bên ngoài lớn bất thường.",
    "frac_out":        "Tỉ lệ byte do nguồn bên ngoài gửi vào chiếm ưu thế.",
    "log_throughput":  "Thông lượng (byte/giây) của các kết nối cao bất thường.",
    "log_peak_cpm":    "Số kết nối dồn dập nhất trong một phút cao bất thường.",
    "periodicity":     "Kết nối lặp lại theo nhịp rất đều (dấu hiệu công cụ tự động).",
    "uniformity":      "Kích thước các kết nối gần như giống hệt nhau (dấu hiệu công cụ tự động).",
    "log_n_ports":     "Nguồn bên ngoài chạm tới nhiều cổng đích khác nhau (dấu hiệu dò quét).",
    "frac_incomplete": "Nhiều kết nối từ nguồn bên ngoài không hoàn tất bắt tay.",
    "svc_rarity":      "Nguồn bên ngoài truy cập dịch vụ không có trong lưu lượng nền chiều vào.",
}

# Thẻ hiện tối đa MAX_MIT mitigation mỗi kỹ thuật (đủ danh sách ở liên kết), ưu tiên mục chặn trực tiếp kỹ thuật.
MAX_MIT = 3
MIT_PICK = {
    "T1190": ["M1050", "M1051", "M1016"],   # WAF, cập nhật phần mềm, quét lỗ hổng
    "T1048": ["M1037", "M1031", "M1057"],   # lọc lưu lượng ra, IPS, chống rò rỉ dữ liệu
    "T1110": ["M1036", "M1032", "M1027"],   # khóa tài khoản sau nhiều lần sai, MFA, chính sách mật khẩu
}

_WHY_RE = re.compile(r"([A-Za-z_]+)\(([+-]?\d+(?:\.\d+)?)\)")

def parse_reasons(why):
    """Tách 'n_squote(+50.0), n_kw(+41.0)' -> [('n_squote','+50.0'), ...] theo thứ tự |z| giảm dần."""
    return _WHY_RE.findall(why or "")

def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None

def pick_mits(tech, mits):
    """Trả (các mitigation hiện trên thẻ, số mục còn lại). Mã trong MIT_PICK không có trong playbook thì bị bỏ qua."""
    if len(mits) <= MAX_MIT:
        return mits, 0
    by_id = {m["id"]: m for m in mits}
    shown = [by_id[i] for i in MIT_PICK.get(tech, []) if i in by_id][:MAX_MIT] or mits[:MAX_MIT]
    return shown, len(mits) - len(shown)

def mit_lines(tech, mits):
    shown, more = pick_mits(tech, mits)
    L = ["• {0} {1}".format(e(m["id"]), e(m["name"])) for m in shown]
    if more:
        L.append("• <i>và {0} mục khác, xem liên kết</i>".format(more))
    return L

def attack_lines(tech):
    """Trả (dòng kỹ thuật, các dòng Mitigations, mỗi mã M một dòng, + liên kết) theo dữ liệu ATT&CK v20 đã đóng gói.
    tech là một mã kỹ thuật, None, hoặc danh sách mã kỹ thuật ứng viên khi bản ghi luồng chưa đủ để chọn một."""
    if tech is None:
        return "🧭 <b>ATT&amp;CK</b>: chưa đủ dấu hiệu để gán kỹ thuật, cần người vận hành xác minh", []
    if isinstance(tech, (list, tuple)):
        T = (ATTACK or {}).get("techniques", {})
        parts, mits, links = [], [], []
        for t in tech:
            x = T.get(t)
            if not x:
                parts.append(e(t)); continue
            tac = ", ".join("{0} {1}".format(a["id"], a["name"]) for a in x.get("tactics", []))
            parts.append("{0} / {1} {2}".format(e(tac), e(t), e(x["name"])))
            if x.get("mitigations"):
                mits.append("<i>{0}</i>:".format(e(t)))
                mits.extend(mit_lines(t, x["mitigations"]))
            links.append(e(x["url"]))
        ver = (ATTACK or {}).get("attack_version", "")
        head = "🧭 <b>ATT&amp;CK v{0} (ứng viên)</b>: ".format(e(ver)) + " | ".join(parts)
        rest = []
        if mits:
            rest.append("🛡 <b>Mitigations (ATT&amp;CK)</b>:")
            rest.extend(mits)
        if links:
            rest.append("🔗 " + " ".join(links))
        return head, rest
    t = (ATTACK or {}).get("techniques", {}).get(tech)
    if not t:
        return "🧭 <b>ATT&amp;CK</b>: {0}".format(e(tech)), []
    ver = ATTACK.get("attack_version", "")
    tac = ", ".join("{0} {1}".format(x["id"], x["name"]) for x in t.get("tactics", []))
    head = "🧭 <b>ATT&amp;CK v{0}</b>: {1} / {2} {3}".format(e(ver), e(tac), e(tech), e(t["name"]))
    rest = []
    mit = t.get("mitigations", [])
    if mit:
        rest.append("🛡 <b>Mitigations (ATT&amp;CK)</b>:")
        rest.extend(mit_lines(tech, mit))
    rest.append("🔗 {0}".format(e(t["url"])))
    return head, rest

def e(s):
    return html.escape(str(s))

def web_location(data):
    """Dòng vị trí cho cảnh báo web: phương thức, đường dẫn (bỏ chuỗi truy vấn vì chứa giá trị) và tên tham số
    hoặc trường bị gắn cờ. location do anomaly.py ghi dạng 'query:<tên>' hoặc 'body:<tên>' (JSON lồng: 'body:a.b')."""
    method = data.get("method") or ""
    try:
        url = urlsplit(str(data.get("url") or "")).path
    except ValueError:
        url = ""
    if len(url) > 120:
        url = url[:117] + "..."
    loc = str(data.get("location") or "")
    part, _, name = loc.partition(":")
    where = {"query": "tham số truy vấn", "body": "trường thân POST"}.get(part, "giá trị")
    s = "📍 <b>Vị trí</b>: {0} {1}".format(e(method), e(url)).rstrip()
    if name:
        s += " | {0} <code>{1}</code>".format(where, e(name))
    return s

def build_message(rule, data):
    level = int(rule.get("level", 0) or 0)
    rid   = rule.get("id", "N/A")
    module   = data.get("module", "anomaly")
    srcip    = data.get("srcip") or data.get("src_ip") or "N/A"
    dstip    = data.get("dstip") or data.get("dest_ip") or ""
    host     = data.get("host", "")
    score    = data.get("score", "")
    severity = data.get("severity", "")
    why      = data.get("why", "")

    head = "🟠 <b>ANOMALY - HIGH</b>" if level >= 12 else "🟡 <b>ANOMALY</b>"
    if module == "anomaly_if_rt":
        head = "⚡ <b>ANOMALY - CẢNH BÁO NHANH</b>" + (" 🟠 <b>HIGH</b>" if level >= 12 else "")
    L = [head]
    L.append("📝 <b>Rule</b> {0} (level {1}) | {2}".format(e(rid), level, e(MODULE_NAME.get(module, module))))
    inbound = module in BEH_MODULES and str(data.get("direction") or "") == "in"
    extra = ""
    if module in BEH_MODULES:
        port = int(_num(data.get("dport_top")) or 0)
        n_ports = int(_num(data.get("n_ports")) or 0)
        # dports: danh sách cổng đích ghép sẵn ("22,80") do anomaly.py phát kèm.
        dports = [p.strip() for p in str(data.get("dports") or "").split(",") if p.strip().isdigit()]
        # Dò nhiều cổng thì mỗi cổng chỉ vài luồng, "cổng nhiều luồng nhất" gần như ngẫu nhiên: ghi số cổng thay cho một cổng.
        if n_ports >= 10:
            extra = " | <b>Cổng</b>: nhiều cổng, {0} cổng khác nhau".format(n_ports)
        elif inbound and 2 <= n_ports <= 3 and len(dports) == n_ports:
            extra = " | <b>Cổng</b> " + ", ".join(dports)
        elif inbound and port:
            extra = " | <b>Cổng</b> {0}".format(port) + (" và {0} cổng khác".format(n_ports - 1) if n_ports > 1 else "")
        if inbound:
            extra += " (bên ngoài khởi tạo)"
    L.append("🌐 <b>Nguồn</b> {0}".format(e(srcip)) + (" ➔ <b>Đích</b> {0}".format(e(dstip)) if dstip else "") + extra
             + (" (Host: {0})".format(e(host)) if host else ""))
    if module in ("anomaly_web", "anomaly_web_body"):
        L.append(web_location(data))
    if score != "":
        try: s = "{0:.3f}".format(float(score))
        except Exception: s = e(score)
        L.append("📊 <b>Điểm</b> {0}".format(s) + (" | <b>Mức độ</b> {0}".format(e(severity)) if severity else ""))
    if module in BEH_MODULES:
        ep = episode_line(data)
        if ep: L.append(ep)
    elif module in ("anomaly_web", "anomaly_web_body"):
        wl = web_time_line(data)
        if wl: L.append(wl)

    reasons = parse_reasons(why)
    if reasons:
        L.append("🔍 <b>Z-score (nguyên nhân)</b>:")
        for feat, z in reasons:
            vi = (ZSCORE_VI_IN if inbound else ZSCORE_VI).get(feat, "") or ZSCORE_VI.get(feat, "")
            if (_num(z) or 0.0) < 0:                       # mô tả trong ZSCORE_VI là cho độ lệch dương
                vi = "thấp hơn lưu lượng nền."
            L.append("• <code>{0}</code> ({1}){2}".format(e(feat), e(z), ": " + e(vi) if vi else ""))

    # Loại hành vi, kỹ thuật và mức tin cậy do anomaly.py (su_co.py) gán, cùng kết luận dùng để quyết định chặn: thẻ chỉ hiển thị.
    kt = str(data.get("ky_thuat") or "")
    tech = (kt.split(",") if "," in kt else kt) or None
    bc = str(data.get("bang_chung") or "")
    txt = e(data.get("ten_hanh_vi") or data.get("loai") or "")
    if bc:
        txt += " (bằng chứng: " + e(bc) + ")"
    L.append("🎯 <b>Hành vi</b>: " + txt)
    L.append("🧪 <b>Tin cậy</b>: " + e(TIN_CAY_VI.get(str(data.get("tin_cay")), data.get("tin_cay") or "")))
    head, rest = attack_lines(tech)
    L.append(head)
    L.extend(rest)

    if str(data.get("ar_action") or "") == "block":
        L.append("⛔ <b>Action</b>: anomaly.py phát tín hiệu chặn, Active Response (suricata-drop) tạm chặn {0} trên IPS, tự gỡ khi "
                 "hết thời hạn chặn. Cần xác minh và xử lý dứt điểm.".format(e(data.get("ar_target") or srcip)))
    return "\n".join(L)

def main():
    log("===== custom-telegram-anomaly duoc goi =====")
    if len(sys.argv) < 4:
        log("Thieu tham so: {0}".format(sys.argv)); sys.exit(1)
    alert_file, chat_id, bot_token = sys.argv[1], sys.argv[2], sys.argv[3]
    try:
        with open(alert_file, "r") as f:
            alert = json.load(f)
    except Exception as ex:
        log("LOI doc/parse alert: {0}".format(ex)); sys.exit(1)

    text = build_message(alert.get("rule", {}) or {}, alert.get("data", {}) or {})
    url = "https://api.telegram.org/bot{0}/sendMessage".format(bot_token)
    payload = {"chat_id": chat_id, "text": text, "parse_mode": "HTML", "disable_web_page_preview": True}
    log("POST -> Telegram (chat_id={0})".format(chat_id))
    try:
        r = requests.post(url, json=payload, timeout=15)
        log("HTTP {0}".format(r.status_code) + ("" if r.status_code == 200 else " : " + r.text[:300]))
    except Exception as ex:
        log("LOI ket noi Telegram: {0}".format(ex)); sys.exit(1)
    sys.exit(0)

if __name__ == "__main__":
    main()
