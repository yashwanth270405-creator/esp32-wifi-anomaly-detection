"""Interactive web UI for the ESP32 traffic monitor.

Run:  python logger1.py       then open http://localhost:8000
Reuses parse(), sha256_of() and the evidence/custody layout from logger.py.
"""
import csv
import json
import os
import re
import threading
from collections import deque
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import serial
from serial.tools import list_ports

from logger import BAUD, EVIDENCE_DIR, LOG_FILE, parse, sha256_of

WEB_PORT = 8000
DEAUTH_ALERT = 10  # same rule as the firmware
COLUMNS = ["laptop_time", "label", "ts_ms", "total", "mgmt", "ctrl", "data",
           "deauth", "probe", "uniq_mac", "rssi_avg", "bytes"]

lock = threading.Lock()
state = {"running": False, "label": "", "operator": "", "port": "",
         "file": "", "rows": 0, "error": "", "last_hash": ""}
recent = deque(maxlen=120)  # last 2 minutes for the charts; the CSV keeps everything
stop_event = threading.Event()


def capture(port, label, operator):
    """Record one capture exactly like logger.py: CSV, flush per row, hash, custody log."""
    try:
        ser = serial.serial_for_url(port, BAUD, timeout=1)  # timeout keeps Stop responsive
    except serial.SerialException as e:
        with lock:
            state.update(running=False, error=f"Could not open {port}: {e}. Close Arduino Serial Monitor.")
        return
    ser.reset_input_buffer()  # drop rows buffered before this capture started

    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    start = datetime.now().astimezone()
    fname = f"capture_{label}_{start.strftime('%Y%m%d_%H%M%S')}.csv"
    fpath = os.path.join(EVIDENCE_DIR, fname)
    rows = 0
    try:
        with open(fpath, "x", newline="") as f:  # "x": never overwrite existing evidence
            w = csv.writer(f)
            w.writerow(COLUMNS)
            with lock:
                state["file"] = fname
            while not stop_event.is_set():
                try:
                    line = ser.readline().decode(errors="ignore").strip()
                except serial.SerialException as e:
                    with lock:
                        state["error"] = f"Serial lost: {e}"
                    break
                parts = parse(line)
                if parts is None:
                    continue
                row = [datetime.now().astimezone().isoformat(timespec="milliseconds"), label] + parts
                w.writerow(row)
                f.flush()
                rows += 1
                with lock:
                    recent.append(row)
                    state["rows"] = rows
    except FileExistsError:
        with lock:
            state.update(running=False, error=f"{fname} already exists, wait a second and retry.")
        ser.close()
        return
    ser.close()

    # A stopped or dropped capture still gets hashed and logged
    end = datetime.now().astimezone()
    digest = sha256_of(fpath)
    new_log = not os.path.exists(LOG_FILE)
    with open(LOG_FILE, "a", newline="") as f:
        w = csv.writer(f)
        if new_log:
            w.writerow(["file", "label", "operator", "start_time", "end_time", "rows", "sha256"])
        w.writerow([fname, label, operator, start.isoformat(timespec="seconds"),
                    end.isoformat(timespec="seconds"), rows, digest])
    with lock:
        state.update(running=False, last_hash=digest)


def verify_captures():
    """Re-hash every file in the custody log and compare with the recorded SHA-256."""
    if not os.path.exists(LOG_FILE):
        return []
    out = []
    with open(LOG_FILE, newline="") as f:
        for r in csv.DictReader(f):
            if not r.get("file"):
                continue  # blank lines in the log
            path = os.path.join(EVIDENCE_DIR, r["file"])
            if not os.path.exists(path):
                result = "missing"
            else:
                result = "OK" if sha256_of(path) == r["sha256"] else "MISMATCH"
            out.append({**r, "result": result})
    return out


class Handler(BaseHTTPRequestHandler):
    def send(self, body, ctype="application/json", code=200):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            self.send(PAGE, "text/html")
        elif self.path == "/api/state":
            with lock:
                self.send(json.dumps({**state, "columns": COLUMNS, "recent": list(recent),
                                      "alert_at": DEAUTH_ALERT}))
        elif self.path == "/api/ports":
            self.send(json.dumps([p.device for p in list_ports.comports()]))
        elif self.path == "/api/captures":
            self.send(json.dumps(verify_captures()))
        else:
            self.send('{"error":"not found"}', code=404)

    def do_POST(self):
        if self.path == "/api/start":
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            except ValueError:
                return self.send('{"error":"bad request"}', code=400)
            port = str(body.get("port", "")).strip()
            label = re.sub(r"[^\w-]", "_", str(body.get("label", "")).strip()) or "unlabelled"
            operator = str(body.get("operator", "")).strip() or "unknown"
            if not port:
                return self.send('{"error":"choose a port"}', code=400)
            with lock:
                if state["running"]:
                    return self.send('{"error":"already running"}', code=409)
                recent.clear()
                state.update(running=True, label=label, operator=operator, port=port,
                             file="", rows=0, error="", last_hash="")
            stop_event.clear()
            threading.Thread(target=capture, args=(port, label, operator), daemon=True).start()
            self.send('{"ok":true}')
        elif self.path == "/api/stop":
            stop_event.set()
            self.send('{"ok":true}')
        else:
            self.send('{"error":"not found"}', code=404)

    def log_message(self, *args):
        pass


PAGE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ESP32 Wi-Fi Traffic Monitor</title>
<style>
 :root{--bg:#0f1419;--card:#1a2129;--line:#2a333d;--text:#e6e9ec;--dim:#8b96a3;
       --blue:#4c9be8;--red:#e5534b;--green:#3fb950;--amber:#d29922}
 *{box-sizing:border-box} body{margin:0;font:14px/1.4 system-ui,Segoe UI,sans-serif;background:var(--bg);color:var(--text)}
 header{display:flex;align-items:center;justify-content:space-between;padding:14px 20px;border-bottom:1px solid var(--line)}
 h1{font-size:18px;margin:0} h2{font-size:14px;margin:0 0 10px;color:var(--dim);font-weight:600;text-transform:uppercase;letter-spacing:.04em}
 main{padding:16px 20px;display:grid;gap:16px;grid-template-columns:320px 1fr}
 .card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px}
 label{display:block;font-size:12px;color:var(--dim);margin:8px 0 4px}
 input,select{width:100%;padding:7px 9px;border-radius:6px;border:1px solid var(--line);background:#0f1419;color:var(--text);font:inherit}
 .row{display:flex;gap:8px} button{flex:1;padding:9px;border:0;border-radius:6px;font:inherit;font-weight:600;cursor:pointer}
 button:disabled{opacity:.4;cursor:not-allowed} #start{background:var(--green);color:#04120a} #stop{background:var(--red);color:#fff}
 .ghost{background:transparent;border:1px solid var(--line);color:var(--text);flex:0 0 auto;padding:7px 10px}
 #status{padding:6px 14px;border-radius:20px;font-weight:700;letter-spacing:.03em}
 .s-idle{background:#2a333d;color:var(--dim)} .s-normal{background:#12361e;color:var(--green)} .s-alert{background:#4a1714;color:#ff8a80;animation:pulse 1s infinite}
 @keyframes pulse{50%{opacity:.6}}
 .tiles{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}
 .tile{background:#0f1419;border:1px solid var(--line);border-radius:6px;padding:10px}
 .tile b{display:block;font-size:22px;font-variant-numeric:tabular-nums} .tile span{font-size:12px;color:var(--dim)}
 canvas{width:100%;height:170px;display:block}
 table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums;font-size:12.5px}
 th,td{padding:4px 8px;border-bottom:1px solid var(--line);text-align:right;white-space:nowrap} th{color:var(--dim);font-weight:600}
 th:first-child,td:first-child{text-align:left} tr.alert td{background:#3a1512}
 .scroll{max-height:260px;overflow:auto} .ok{color:var(--green)} .bad{color:var(--red);font-weight:700}
 #msg{min-height:18px;font-size:12px;margin-top:8px} .err{color:#ff8a80} .info{color:var(--dim)}
 .hash{font-family:ui-monospace,Consolas,monospace;font-size:11px;word-break:break-all;color:var(--dim)}
 .full{grid-column:1/-1} @media(max-width:900px){main{grid-template-columns:1fr}.tiles{grid-template-columns:repeat(2,1fr)}}
</style></head><body>
<header><h1>ESP32 Wi-Fi Traffic Monitor <small style="color:var(--dim);font-weight:400">· channel 1</small></h1>
<div id="status" class="s-idle" role="status" aria-live="polite">IDLE</div></header>
<main>
 <section class="card">
  <h2>Capture</h2>
  <label for="port">Serial port</label>
  <div class="row"><select id="port"></select><button class="ghost" id="refresh" title="Refresh ports">↻</button></div>
  <label for="label">Scenario label</label>
  <input id="label" list="labels" value="normal" placeholder="normal, deauth_test, flood_test">
  <datalist id="labels"><option value="normal"><option value="deauth_test"><option value="flood_test"></datalist>
  <label for="operator">Operator</label>
  <input id="operator" placeholder="Your name">
  <div class="row" style="margin-top:14px"><button id="start">Start capture</button><button id="stop" disabled>Stop</button></div>
  <div id="msg" aria-live="polite"></div>
  <label>Recording to</label><div id="file" class="hash">—</div>
  <label>Last SHA-256</label><div id="hash" class="hash">—</div>
 </section>
 <section class="card">
  <h2>Live (last 1 s)</h2>
  <div class="tiles">
   <div class="tile"><b id="t-total">–</b><span>packets / s</span></div>
   <div class="tile"><b id="t-deauth">–</b><span>deauth / s</span></div>
   <div class="tile"><b id="t-mac">–</b><span>unique MACs</span></div>
   <div class="tile"><b id="t-rssi">–</b><span>avg RSSI (dBm)</span></div>
  </div>
  <h2 style="margin-top:14px"><span style="color:var(--blue)">━ Packets / s</span> &nbsp; <span style="color:var(--amber)">━ Data frames / s</span></h2><canvas id="c1"></canvas>
  <h2 style="margin-top:10px">Deauth / s <span style="text-transform:none">(red line = alert at <span id="thr"></span>)</span></h2><canvas id="c2"></canvas>
 </section>
 <section class="card full"><h2>Recent windows <span id="rows" style="text-transform:none"></span></h2>
  <div class="scroll"><table id="recent"></table></div></section>
 <section class="card full"><div class="row" style="align-items:center;justify-content:space-between">
  <h2 style="margin:0">Evidence integrity (chain of custody)</h2><button class="ghost" id="verify">Verify all hashes</button></div>
  <div class="scroll" style="margin-top:10px"><table id="caps"></table></div></section>
</main>
<script>
const $ = id => document.getElementById(id);
const COL = {total:3, data:6, deauth:7, mac:9, rssi:10};
let running = false;

function msg(text, cls){ $("msg").textContent = text; $("msg").className = cls || "info"; }

async function loadPorts(){
  const ports = await (await fetch("/api/ports")).json();
  const cur = $("port").value;
  $("port").innerHTML = ports.length ? ports.map(p => `<option>${p}</option>`).join("") : "<option value=''>No ports found</option>";
  if (ports.includes(cur)) $("port").value = cur;
}

function chart(canvas, series, colors, threshold){
  const dpr = window.devicePixelRatio || 1, w = canvas.clientWidth, h = canvas.clientHeight;
  canvas.width = w * dpr; canvas.height = h * dpr;
  const g = canvas.getContext("2d"); g.scale(dpr, dpr); g.clearRect(0, 0, w, h);
  const n = 120, padL = 40, padB = 18, pw = w - padL - 6, ph = h - padB - 6;
  let max = Math.max(1, threshold || 0, ...series.flat()) * 1.1;
  g.font = "11px system-ui"; g.fillStyle = "#8b96a3"; g.strokeStyle = "#2a333d";
  for (let i = 0; i <= 3; i++){ const y = 6 + ph - ph * i / 3;
    g.beginPath(); g.moveTo(padL, y); g.lineTo(w - 6, y); g.stroke();
    g.fillText(Math.round(max * i / 3), 4, y + 4); }
  g.fillText("−120 s", padL, h - 4); g.fillText("now", w - 30, h - 4);
  const x = i => padL + pw * (n - series[0].length + i) / (n - 1), y = v => 6 + ph - ph * v / max;
  if (threshold){ g.strokeStyle = "#e5534b"; g.setLineDash([5, 4]); g.beginPath();
    g.moveTo(padL, y(threshold)); g.lineTo(w - 6, y(threshold)); g.stroke(); g.setLineDash([]); }
  series.forEach((s, k) => { g.strokeStyle = colors[k]; g.lineWidth = 1.8; g.beginPath();
    s.forEach((v, i) => i ? g.lineTo(x(i), y(v)) : g.moveTo(x(i), y(v))); g.stroke(); });
}

async function poll(){
  let s;
  try { s = await (await fetch("/api/state")).json(); }
  catch { msg("Dashboard server not reachable. Is dashboard.py running?", "err"); return; }
  const wasRunning = running; running = s.running;
  $("start").disabled = running; $("stop").disabled = !running;
  ["port","label","operator","refresh"].forEach(id => $(id).disabled = running);
  $("thr").textContent = s.alert_at;
  $("file").textContent = s.file || "—"; $("hash").textContent = s.last_hash || "—";
  $("rows").textContent = s.rows ? `· ${s.rows} rows saved` : "";
  if (s.error) msg(s.error, "err"); else if (running) msg(`Recording from ${s.port}…`);
  if (wasRunning && !running){ if (!s.error) msg("Capture stopped, hashed and logged.", "info"); loadCaptures(); }

  const r = s.recent, last = r[r.length - 1];
  const alert = running && last && +last[COL.deauth] >= s.alert_at;
  $("status").textContent = !running ? "IDLE" : alert ? "!! ANOMALY !!" : "NORMAL";
  $("status").className = !running ? "s-idle" : alert ? "s-alert" : "s-normal";
  $("t-total").textContent = last ? last[COL.total] : "–"; $("t-deauth").textContent = last ? last[COL.deauth] : "–";
  $("t-mac").textContent = last ? last[COL.mac] : "–"; $("t-rssi").textContent = last ? last[COL.rssi] : "–";

  const col = c => r.map(x => +x[c]);
  chart($("c1"), [col(COL.total), col(COL.data)], ["#4c9be8", "#d29922"]);
  chart($("c2"), [col(COL.deauth)], ["#e5534b"], s.alert_at);

  const head = "<tr>" + s.columns.map(c => `<th>${c}</th>`).join("") + "</tr>";
  $("recent").innerHTML = head + r.slice(-30).reverse().map(row =>
    `<tr class="${+row[COL.deauth] >= s.alert_at ? "alert" : ""}">` +
    row.map((v, i) => `<td>${i === 0 ? v.slice(11, 23) : v}</td>`).join("") + "</tr>").join("");
}

async function loadCaptures(){
  const caps = await (await fetch("/api/captures")).json();
  const esc = t => String(t).replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"})[c]);
  $("caps").innerHTML = "<tr><th>file</th><th>label</th><th>operator</th><th>start</th><th>rows</th><th>sha256</th><th>check</th></tr>" +
    (caps.length ? caps.map(c => `<tr><td>${esc(c.file)}</td><td>${esc(c.label)}</td><td>${esc(c.operator)}</td>
      <td>${esc(c.start_time)}</td><td>${esc(c.rows)}</td><td class="hash" style="text-align:left">${esc(c.sha256).slice(0, 16)}…</td>
      <td class="${c.result === "OK" ? "ok" : "bad"}">${c.result === "OK" ? "✔ OK" : "✘ " + esc(c.result)}</td></tr>`).join("")
     : "<tr><td colspan=7>No captures yet.</td></tr>");
}

$("start").onclick = async () => {
  const res = await fetch("/api/start", {method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({port: $("port").value, label: $("label").value, operator: $("operator").value})});
  const j = await res.json(); if (!res.ok) msg(j.error, "err"); else poll();
};
$("stop").onclick = () => fetch("/api/stop", {method: "POST"});
$("refresh").onclick = loadPorts;
$("verify").onclick = () => { loadCaptures(); msg("Hashes re-computed from the files on disk."); };

loadPorts(); loadCaptures(); poll(); setInterval(poll, 1000);
</script></body></html>"""


if __name__ == "__main__":
    # 127.0.0.1 only: the dashboard can start captures, so keep it off the network
    server = ThreadingHTTPServer(("127.0.0.1", WEB_PORT), Handler)
    print(f"Dashboard: http://localhost:{WEB_PORT}   (Ctrl+C to quit)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        stop_event.set()
        print("\nStopping...")