# TP-LINK WiFi AI Analyzer - Windows 10, Python standard library only (read-only tool)
import json, os, re, socket, ipaddress, subprocess, sys, time, secrets, threading, webbrowser, urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

TOKEN = secrets.token_urlsafe(16)
BASE = os.path.dirname(os.path.abspath(getattr(sys, "_MEIPASS", None) and sys._MEIPASS + "/x" or __file__))
CF = "https://speed.cloudflare.com/"
UA = {"User-Agent": "Mozilla/5.0 WiFiAnalyzer"}

def run(cmd, timeout=30):
    return subprocess.run(cmd, capture_output=True, encoding="oem", errors="replace", timeout=timeout,
                          creationflags=0x08000000).stdout

def pick(d, *keys):
    for k in keys:
        if k in d: return d[k]
    return None

def num(s):
    m = re.search(r"\d+(?:[.,]\d+)?", s or "")
    return float(m[0].replace(",", ".")) if m else None

def wifi():
    raw = run(["netsh", "wlan", "show", "interfaces"])
    d = {}
    for line in raw.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            d.setdefault(k.strip(), v.strip())
    return {"ssid": d.get("SSID"), "bssid": pick(d, "BSSID", "AP BSSID"),
            "radio": pick(d, "Radio type", "Type de radio"), "channel": num(pick(d, "Channel", "Canal")),
            "signal": num(d.get("Signal")), "auth": pick(d, "Authentication", "Authentification"),
            "cipher": pick(d, "Cipher", "Chiffrement"),
            "rx": num(pick(d, "Receive rate (Mbps)", "Réception (Mbits/s)")),
            "tx": num(pick(d, "Transmit rate (Mbps)", "Transmission (Mbits/s)")), "raw": raw}

def netcfg():
    ps = ("@(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | "
          "Where-Object DefaultIPGateway | Select-Object IPAddress,IPSubnet,DefaultIPGateway) | ConvertTo-Json -Depth 3")
    data = json.loads(run(["powershell", "-NoProfile", "-Command", ps]) or "[]")
    for a in data if isinstance(data, list) else [data]:
        for ip, mask in zip(a["IPAddress"], a["IPSubnet"]):
            gw = next((g for g in a["DefaultIPGateway"] if "." in g), None)
            if "." in ip and gw: return {"ip": ip, "mask": mask, "gateway": gw}
    raise RuntimeError("لم يتم العثور على اتصال شبكة نشط")

def networks():
    nets, ssid, cur = [], "", None
    for line in run(["netsh", "wlan", "show", "networks", "mode=bssid"]).splitlines():
        if ":" not in line: continue
        k, v = (x.strip() for x in line.split(":", 1))
        if re.match(r"SSID \d+", k): ssid = v
        elif re.match(r"BSSID \d+", k):
            cur = {"ssid": ssid or "(مخفية)", "bssid": v, "signal": 0, "channel": None}; nets.append(cur)
        elif cur and k == "Signal": cur["signal"] = num(v) or 0
        elif cur and k in ("Channel", "Canal"): cur["channel"] = int(num(v) or 0)
    me = (wifi()["bssid"] or "").lower()
    scores = {c: round(sum(n["signal"] * (1 - abs(n["channel"] - c) / 5) for n in nets
              if n["channel"] and n["channel"] <= 14 and abs(n["channel"] - c) < 5
              and n["bssid"].lower() != me)) for c in (1, 6, 11)}
    return {"networks": nets, "scores": scores, "best": min(scores, key=scores.get)}

def ping(host, n=10):
    times = []
    for line in run(["ping", "-n", str(n), host]).splitlines():
        m = re.search(r"[=<]\s*(\d+)\s*ms.*TTL=", line, re.I)
        if m: times.append(int(m[1]))
    jit = sum(abs(a - b) for a, b in zip(times, times[1:])) / max(len(times) - 1, 1)
    return {"avg": round(sum(times) / len(times), 1) if times else None,
            "jitter": round(jit, 1) if times else None, "loss": round(100 * (n - len(times)) / n)}

def transfer(upload, seconds=8):
    end, start = time.time() + seconds, time.time()
    total, errors, lock = [0], [], threading.Lock()
    def add(n):
        with lock: total[0] += n
    def worker():
        try:
            while time.time() < end:
                if upload:
                    body = bytes(1_000_000)
                    urllib.request.urlopen(urllib.request.Request(CF + "__up", body, UA), timeout=20).read()
                    add(len(body))
                else:
                    with urllib.request.urlopen(urllib.request.Request(CF + "__down?bytes=10000000", headers=UA), timeout=20) as r:
                        while time.time() < end and (chunk := r.read(65536)): add(len(chunk))
        except Exception as e: errors.append(str(e))
    ts = [threading.Thread(target=worker) for _ in range(4)]
    for t in ts: t.start()
    for t in ts: t.join()
    if not total[0]: raise RuntimeError("فشل اختبار السرعة: " + (errors[0] if errors else "لا بيانات"))
    return round(total[0] * 8 / (time.time() - start) / 1e6, 1)

def speed():
    return {"internet": ping("1.1.1.1"), "router": ping(netcfg()["gateway"]),
            "down": transfer(False), "up": transfer(True)}

def devices():
    c = netcfg()
    me = ipaddress.ip_address(c["ip"])
    if not me.is_private: raise RuntimeError("الفحص مسموح للشبكات المحلية الخاصة فقط")
    net = ipaddress.ip_network(f"{c['ip']}/{c['mask']}", strict=False)
    if net.prefixlen < 24: net = ipaddress.ip_network(f"{c['ip']}/24", strict=False)
    with ThreadPoolExecutor(64) as ex:
        list(ex.map(lambda h: run(["ping", "-n", "1", "-w", "600", str(h)]), net.hosts()))
    found = {}
    for ip, mac in re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+((?:[0-9a-f]{2}-){5}[0-9a-f]{2})", run(["arp", "-a"]), re.I):
        if ipaddress.ip_address(ip) in net.hosts() and mac.lower() != "ff-ff-ff-ff-ff-ff": found[ip] = mac
    def info(item):
        ip, mac = item
        try: name = socket.gethostbyaddr(ip)[0]
        except OSError: name = "غير معروف"
        role = "الراوتر" if ip == c["gateway"] else ("عنوان MAC عشوائي (غالباً هاتف)" if int(mac[:2], 16) & 2 else "")
        return {"ip": ip, "mac": mac, "name": name, "role": role}
    out = [info(i) for i in found.items()]
    out.append({"ip": c["ip"], "mac": "-", "name": socket.gethostname(), "role": "هذا الحاسوب"})
    return sorted(out, key=lambda d: ipaddress.ip_address(d["ip"]))

def security():
    gw, auth = netcfg()["gateway"], wifi()["auth"] or "غير معروف"
    ports = {}
    for p in (22, 23, 53, 80, 443):
        with socket.socket() as s:
            s.settimeout(1); ports[p] = s.connect_ex((gw, p)) == 0
    return {"auth": auth, "gateway": gw, "ports": ports}

def ai(body):
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key: return {"answer": None}
    req = {"model": "claude-sonnet-5-6", "max_tokens": 4000,
           "system": "أنت مساعد شبكات. أجب بالعربية باختصار اعتماداً على البيانات المقاسة فقط، ولا تخترع قيماً. لا تساعد في اختراق الشبكات.",
           "messages": [{"role": "user", "content": json.dumps(body, ensure_ascii=False)[:8000]}]}
    r = urllib.request.Request("https://api.anthropic.com/v1/messages", json.dumps(req).encode(),
        {"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"})
    res = json.load(urllib.request.urlopen(r, timeout=90))
    return {"answer": "".join(b.get("text", "") for b in res["content"])}

API = {"status": lambda: {"wifi": wifi(), "net": netcfg()}, "speed": speed, "channels": networks,
       "devices": devices, "security": security}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, data, ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        if self.path.split("?")[0] != "/": return self.send(404, b"")
        with open(os.path.join(BASE, "index.html"), "rb") as f: self.send(200, f.read(), "text/html")
    def do_POST(self):
        if not secrets.compare_digest(self.headers.get("X-Token", "").encode(), TOKEN.encode()):
            return self.send(403, b'{"error":"forbidden"}')
        name, code = self.path.removeprefix("/api/"), 200
        try:
            if name == "ai":
                out = ai(json.loads(self.rfile.read(min(int(self.headers["Content-Length"]), 20000))))
            else: out = API[name]()
        except Exception as e: out, code = {"error": str(e)}, 500
        self.send(code, json.dumps(out, ensure_ascii=False).encode())

if __name__ == "__main__":
    if os.name != "nt": sys.exit("Windows only")
    lan = "--lan" in sys.argv
    srv = ThreadingHTTPServer(("0.0.0.0" if lan else "127.0.0.1", 8765), H)
    url = f"http://127.0.0.1:8765/#{TOKEN}"
    print("Open:", url)
    if lan: print("Phone:", f"http://{netcfg()['ip']}:8765/#{TOKEN}")
    webbrowser.open(url)
    srv.serve_forever()
