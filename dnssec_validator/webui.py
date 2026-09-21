"""Web dashboard and standalone HTML report.

``python app.py`` (or ``dnssec-validator web``) starts a small local HTTP server
built on the standard library - no web framework needed - and opens a
single-page dashboard.  Enter a domain, and the full
:class:`~dnssec_validator.audit.SecurityAuditor` pipeline runs server-side; the
page renders the JSON report with scores, findings and every validation step.

The same page, with the report embedded, is what ``dnssec-validator audit
--html report.html`` writes, so the terminal and the browser share one renderer.
"""

from __future__ import annotations

import json
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional
from urllib.parse import parse_qs, urlparse

from . import __version__
from .audit import AuditReport, SecurityAuditor
from .transport import DEFAULT_RESOLVER, DNSClient
from .validator import DNSSECValidator

INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DNS Security Validator</title>
<style>
:root{--bg:#f6f7fb;--card:#ffffff;--ink:#1c2331;--muted:#66708a;--line:#e3e7ef;--accent:#2f6df6;
 --pass:#1f9d55;--warn:#d98a12;--fail:#d93a3a;--info:#4f6fd0;--chip:#eef2ff;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
@media (prefers-color-scheme:dark){:root{--bg:#0f1420;--card:#171e2d;--ink:#e6e9f2;--muted:#95a0ba;--line:#283149;--chip:#232c44}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,sans-serif}
header{padding:26px 24px 10px;max-width:1100px;margin:0 auto}
h1{margin:0;font-size:24px;letter-spacing:-.01em}h1 small{color:var(--muted);font-weight:400;font-size:14px;margin-left:10px}
.sub{color:var(--muted);margin:4px 0 0}
main{max-width:1100px;margin:0 auto;padding:0 24px 60px}
form{display:flex;gap:10px;flex-wrap:wrap;align-items:center;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin:16px 0}
input[type=text],select{font:inherit;padding:9px 12px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--ink)}
input[type=text]{flex:1;min-width:220px}
button{font:inherit;font-weight:600;padding:9px 18px;border:0;border-radius:8px;background:var(--accent);color:#fff;cursor:pointer}
button[disabled]{opacity:.6;cursor:wait}button.ghost{background:var(--chip);color:var(--ink)}
label.chk{color:var(--muted);display:flex;gap:6px;align-items:center;font-size:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px 20px}
.card h2{margin:0 0 10px;font-size:16px;display:flex;align-items:center;gap:10px;justify-content:space-between}
.badge{display:inline-block;font-size:12px;font-weight:700;letter-spacing:.03em;padding:3px 9px;border-radius:999px;color:#fff;background:var(--muted)}
.b-pass{background:var(--pass)}.b-warn{background:var(--warn)}.b-fail{background:var(--fail)}.b-info{background:var(--info)}
.summary{display:grid;grid-template-columns:200px 1fr;gap:20px;align-items:center}
@media(max-width:640px){.summary{grid-template-columns:1fr}}
.ring{position:relative;width:170px;height:170px;margin:auto}.ring svg{transform:rotate(-90deg)}
.ring .num{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}
.ring .num b{font-size:44px;line-height:1;color:var(--ink)}.ring .num span{color:var(--muted);font-size:13px}
.verdict{font-size:17px;font-weight:600;margin:0 0 10px}
.bars{display:grid;gap:8px}.bar{display:grid;grid-template-columns:minmax(150px,240px) 1fr 60px;gap:10px;align-items:center;font-size:14px}
.bar .track{height:8px;background:var(--line);border-radius:6px;overflow:hidden}.bar .fill{height:100%;border-radius:6px}
.bar .pts{text-align:right;color:var(--muted);font-family:var(--mono);font-size:12px}
ul.findings{list-style:none;margin:0;padding:0;display:grid;gap:8px}
ul.findings li{display:grid;grid-template-columns:10px 1fr;gap:12px;align-items:start}
ul.findings .dot{width:10px;height:10px;border-radius:50%;margin-top:7px}
ul.findings b{display:block}ul.findings span{color:var(--muted);font-size:13.5px}
.steps{list-style:none;margin:0;padding:0}.steps li{display:grid;grid-template-columns:22px 1fr;gap:8px;padding:6px 0;border-top:1px solid var(--line)}
.steps li:first-child{border-top:0}.steps .ok{color:var(--pass);font-weight:700}.steps .no{color:var(--fail);font-weight:700}
.steps small{display:block;color:var(--muted);font-family:var(--mono);font-size:12px;word-break:break-word}
.path{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin:8px 0 12px}
.hop{padding:5px 11px;border-radius:8px;background:var(--chip);font-family:var(--mono);font-size:13px;border-left:4px solid var(--muted)}
.hop.SECURE{border-color:var(--pass)}.hop.INSECURE{border-color:var(--warn)}.hop.BOGUS{border-color:var(--fail)}
.arrow{color:var(--muted)}
details{border-top:1px solid var(--line);padding:6px 0}details summary{cursor:pointer;font-weight:600;font-size:14px}
table{width:100%;border-collapse:collapse;font-size:13.5px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line)}th{color:var(--muted);font-weight:600}
td.mono{font-family:var(--mono);font-size:12.5px}
.kv{color:var(--muted);font-size:13.5px;margin:0 0 8px}.kv b{color:var(--ink);font-family:var(--mono);font-weight:500}
.wide{grid-column:1/-1}.error{background:#fff1f1;color:#8a1f1f;border:1px solid #f3c4c4;padding:12px 14px;border-radius:10px}
@media (prefers-color-scheme:dark){.error{background:#3a1c1c;color:#ffc9c9;border-color:#6b2b2b}}
pre{background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:12px;overflow:auto;font-size:12px}
.spinner{display:inline-block;width:16px;height:16px;border:2px solid #fff;border-right-color:transparent;border-radius:50%;animation:s .7s linear infinite;vertical-align:-3px;margin-right:6px}
@keyframes s{to{transform:rotate(360deg)}}
footer{color:var(--muted);font-size:12.5px;text-align:center;margin-top:30px}
</style>
</head>
<body>
<header>
  <h1>DNS Security Validator <small>DNSSEC chain-of-trust audit</small></h1>
  <p class="sub">Validates RRSIG → DNSKEY → DS from the root trust anchor, proves non-existence, audits key lifecycle and simulates tampering.</p>
</header>
<main>
  <form id="f">
    <input type="text" id="domain" placeholder="domain, e.g. example.com" autocomplete="off" required>
    <select id="rtype"><option>A</option><option>AAAA</option><option>MX</option><option>TXT</option><option>NS</option><option>SOA</option></select>
    <label class="chk"><input type="checkbox" id="tamper" checked> run tampering lab</label>
    <button id="run" type="submit">Audit</button>
    <button id="dl" type="button" class="ghost" style="display:none">Download HTML report</button>
  </form>
  <div id="out"></div>
  <footer>DNS Security Validator __VERSION__ · RFC 4033-4035 · RFC 5155 · RFC 6781</footer>
</main>
<script>
const $=s=>document.querySelector(s);const esc=v=>String(v??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const sev={VALID:'pass',VERIFIED:'pass',SECURE:'pass',STABLE:'pass',DETECTED:'pass','NOT REQUIRED':'pass',
 UNSIGNED:'warn',INSECURE:'warn',NONE:'warn',NXDOMAIN:'info',NODATA:'info',SKIPPED:'info','NOT RUN':'info',
 INVALID:'fail',FAILED:'fail',BOGUS:'fail','DS MISMATCH':'fail','SIGNATURES EXPIRED':'fail',UNEXPECTED:'fail',ERROR:'warn'};
const cls=s=>sev[s]||(String(s).includes('Rollover')?'info':String(s).includes('DS NOT')?'warn':'info');
const badge=s=>`<span class="badge b-${cls(s)}">${esc(s)}</span>`;
const col={pass:'var(--pass)',warn:'var(--warn)',fail:'var(--fail)',info:'var(--info)'};
const steps=(list,cap)=>`<ul class="steps">${(list||[]).map(s=>`<li><span class="${s.ok?'ok':'no'}">${s.ok?'✓':'✗'}</span><div>${esc(s.name)}${s.detail?`<small>${esc(s.detail)}</small>`:''}</div></li>`).join('')}</ul>`;
let current=null;
function render(r){
  current=r;$('#dl').style.display='inline-block';
  const gcol=r.score>=75?'var(--pass)':r.score>=55?'var(--warn)':'var(--fail)';
  const circ=2*Math.PI*70, dash=circ*r.score/100;
  let h=`<div class="card"><div class="summary">
   <div class="ring"><svg width="170" height="170"><circle cx="85" cy="85" r="70" stroke="var(--line)" stroke-width="14" fill="none"/>
   ${r.score>0?`<circle cx="85" cy="85" r="70" stroke="${gcol}" stroke-width="14" fill="none" stroke-linecap="round" stroke-dasharray="${dash} ${circ}"/>`:''}</svg>
   <div class="num"><b>${r.grade}</b><span>${r.score} / 100</span></div></div>
   <div><p class="verdict">${esc(r.verdict)}</p>
   <p class="kv">Domain <b>${esc(r.domain)}</b> &nbsp; Type <b>${esc(r.rtype)}</b> &nbsp; Resolver <b>${esc(r.nameserver)}</b> &nbsp; ${esc(r.generated_at)} &nbsp; ${r.duration_seconds}s</p>
   <div class="bars">${r.sections.map(s=>`<div class="bar"><span>${esc(s.label)} ${badge(s.status)}</span><div class="track"><div class="fill" style="width:${100*s.points/s.max_points}%;background:${col[cls(s.status)]}"></div></div><span class="pts">${s.points}/${s.max_points}</span></div>`).join('')}</div>
   </div></div></div>`;
  if(r.error)h+=`<p class="error">${esc(r.error)}</p>`;
  h+=`<div class="card" style="margin-top:16px"><h2>Findings</h2><ul class="findings">${r.findings.map(f=>`<li><span class="dot" style="background:${col[f.severity]}"></span><div><b>${esc(f.title)}</b><span>${esc(f.detail)}</span></div></li>`).join('')}</ul></div>`;
  h+=`<div class="grid" style="margin-top:16px">`;
  const v=r.validation;if(v)h+=`<div class="card"><h2>1 · Chain of trust ${badge(v.status)}</h2>
   <p class="kv">Zone <b>${esc(v.zone||'-')}</b> &nbsp; Answer <b>${esc((v.answers||[]).join(', ')||'-')}</b>${v.failure_stage?` &nbsp; Failure point <b>${esc(v.failure_stage)}</b>`:''}</p>${steps(v.steps)}
   ${v.failure_reason?`<p class="kv" style="margin-top:8px">Reason: ${esc(v.failure_reason)}</p>`:''}</div>`;
  const p=r.resolution;if(p){h+=`<div class="card"><h2>2 · Resolution path ${badge(p.status)}</h2>
   <p class="kv">Mode <b>${esc(p.mode)}</b> &nbsp; IP <b>${esc((p.answers||[]).join(', ')||'-')}</b>${p.cname_chain&&p.cname_chain.length?` &nbsp; CNAME <b>${esc(p.cname_chain.join(' → '))}</b>`:''}</p>
   <div class="path">${p.path.map((hp,i)=>`${i?'<span class="arrow">→</span>':''}<span class="hop ${hp.status}" title="${esc(hp.status)}">${esc(hp.cname_restart?'[CNAME] ':'')}${esc(hp.zone==='.'?'Root':hp.zone)}</span>`).join('')}</div>
   ${p.path.map(hp=>`<details><summary>${esc(hp.zone==='.'?'. (root)':hp.zone)} ${badge(hp.status)} <small style="color:var(--muted);font-weight:400">${esc((hp.servers||[]).join(', '))}</small></summary>${steps(hp.steps)}</details>`).join('')}
   ${p.answer_validation?`<details><summary>Answer RRset ${badge(p.answer_validation.status)}</summary>${steps(p.answer_validation.steps)}</details>`:''}
   ${p.denial?`<details><summary>Denial of existence ${badge(p.denial.proof_status)}</summary>${steps(p.denial.steps)}</details>`:''}
   ${p.error?`<p class="kv">Note: ${esc(p.error)}</p>`:''}</div>`;}
  const d=r.denial;if(d)h+=`<div class="card"><h2>3 · Denial of existence ${badge(d.proof_status)}</h2>
   <p class="kv">Query <b>${esc(r.denial_query||d.query)} ${esc(d.rtype)}</b> &nbsp; Result <b>${esc(d.result)}</b> &nbsp; Proof <b>${esc(d.proof_type)}</b>${d.zone?` &nbsp; Zone <b>${esc(d.zone)}</b>`:''}</p>${steps(d.steps)}</div>`;
  const l=r.lifecycle;if(l)h+=`<div class="card"><h2>4 · Key lifecycle ${badge(l.status)}</h2>
   <ul class="findings">${l.observations.map(o=>`<li><span class="dot" style="background:var(--info)"></span><div><span>${esc(o)}</span></div></li>`).join('')}</ul>
   ${l.keys.length?`<table style="margin-top:10px"><tr><th>Role</th><th>Tag</th><th>Algorithm</th><th>Bits</th><th>Signs</th><th>DS</th></tr>${l.keys.map(k=>`<tr><td>${k.role}</td><td class="mono">${k.key_tag}</td><td>${esc(k.algorithm_name)}</td><td>${k.bits??'?'}</td><td>${[k.signs_dnskey?'DNSKEY':'',k.signs_data?'zone data':''].filter(Boolean).join(' + ')||'-'}</td><td>${k.ds_published?'✓':'-'}</td></tr>`).join('')}</table>`:''}
   ${l.ds_records.length?`<table style="margin-top:10px"><tr><th>DS tag</th><th>Alg</th><th>Digest</th><th>Matches DNSKEY</th></tr>${l.ds_records.map(x=>`<tr><td class="mono">${x.key_tag}</td><td>${x.algorithm}</td><td>${x.digest_type}</td><td style="color:${x.matches_key?'var(--pass)':'var(--fail)'}">${x.matches_key?'yes':'NO'}</td></tr>`).join('')}</table>`:''}
   ${l.signatures.length?`<table style="margin-top:10px"><tr><th>RRSIG</th><th>Key</th><th>Expires</th><th>Left</th></tr>${l.signatures.map(x=>`<tr><td>${esc(x.type_covered)}</td><td class="mono">${x.key_tag}</td><td class="mono">${esc(x.expiration)}</td><td style="color:${x.valid_now?'inherit':'var(--fail)'}">${x.days_remaining} d${x.valid_now?'':' (EXPIRED)'}</td></tr>`).join('')}</table>`:''}</div>`;
  if(r.tamper&&r.tamper.length){const okAll=r.tamper.every(t=>(t.result.failure_stage||null)===(t.expected_stage||null));
   h+=`<div class="card wide"><h2>5 · Tampering lab ${badge(okAll?'DETECTED':'UNEXPECTED')}</h2>
   <table><tr><th>Scenario</th><th>What the attacker changed</th><th>Verdict</th><th>Failure point</th><th>Expected</th></tr>
   ${r.tamper.map(t=>`<tr><td class="mono">${esc(t.name)}</td><td>${esc(t.description)}</td><td>${badge(t.result.status)}</td><td class="mono">${esc(t.result.failure_stage||'-')}</td><td class="mono" style="color:${(t.result.failure_stage||null)===(t.expected_stage||null)?'var(--pass)':'var(--fail)'}">${esc(t.expected_stage||'-')} ${(t.result.failure_stage||null)===(t.expected_stage||null)?'✓':'✗'}</td></tr>`).join('')}</table>
   ${r.tamper.map(t=>`<details><summary>${esc(t.name)} — steps</summary>${steps(t.result.steps)}</details>`).join('')}</div>`;}
  h+=`</div><details style="margin-top:16px"><summary>Raw JSON</summary><pre>${esc(JSON.stringify(r,null,2))}</pre></details>`;
  $('#out').innerHTML=h;
}
async function run(e){e&&e.preventDefault();const b=$('#run');b.disabled=true;b.innerHTML='<span class="spinner"></span>Auditing…';$('#out').innerHTML='';
  try{const q=new URLSearchParams({domain:$('#domain').value.trim(),type:$('#rtype').value,tamper:$('#tamper').checked?'1':'0'});
   const res=await fetch('/api/audit?'+q);const j=await res.json();if(!res.ok)throw new Error(j.error||res.statusText);render(j);
  }catch(err){$('#out').innerHTML=`<p class="error">${esc(err.message)}</p>`;}
  b.disabled=false;b.textContent='Audit';}
$('#f').addEventListener('submit',run);
$('#dl').addEventListener('click',async()=>{const res=await fetch('/api/render',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(current)});
 const blob=await res.blob();const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=`dnssec-report-${current.domain}.html`;a.click();});
if(window.__REPORT__){render(window.__REPORT__);$('#domain').value=window.__REPORT__.domain;$('#rtype').value=window.__REPORT__.rtype;$('#f').style.display='none';}
else{const q=new URLSearchParams(location.search);if(q.get('domain')){$('#domain').value=q.get('domain');run();}}
</script>
</body>
</html>
"""


def index_html() -> str:
    return INDEX_HTML.replace("__VERSION__", __version__)


def render_html(report: Any) -> str:
    """Standalone HTML report with the audit JSON embedded (works offline)."""
    payload = report.to_dict() if isinstance(report, AuditReport) else report
    data = json.dumps(payload).replace("</", "<\\/")
    return index_html().replace("<script>", f"<script>window.__REPORT__={data};</script>\n<script>", 1)


# ---------------------------------------------------------------------- #
# HTTP server
# ---------------------------------------------------------------------- #

class DashboardHandler(BaseHTTPRequestHandler):
    server_version = f"dnssec-validator/{__version__}"
    auditor_factory: Callable[[Dict[str, str]], SecurityAuditor]

    def log_message(self, fmt, *args):  # quieter default log
        print(f"  {self.address_string()} {fmt % args}")

    def _send(self, status: int, body: bytes, ctype: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload: Dict[str, Any]) -> None:
        self._send(status, json.dumps(payload).encode(), "application/json; charset=utf-8")

    def do_GET(self) -> None:  # noqa: N802
        url = urlparse(self.path)
        if url.path in ("/", "/index.html"):
            return self._send(HTTPStatus.OK, index_html().encode(), "text/html; charset=utf-8")
        if url.path == "/api/health":
            return self._json(HTTPStatus.OK, {"ok": True, "version": __version__})
        if url.path == "/api/audit":
            params = {k: v[0] for k, v in parse_qs(url.query).items()}
            domain = params.get("domain", "").strip()
            if not domain or any(ch.isspace() for ch in domain) or len(domain) > 253:
                return self._json(HTTPStatus.BAD_REQUEST, {"error": "please enter a valid domain name"})
            try:
                auditor = self.auditor_factory(params)
                report = auditor.audit(domain, params.get("type", "A") or "A")
            except Exception as exc:  # surface as JSON, never a 500 HTML page
                return self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"{type(exc).__name__}: {exc}"})
            return self._json(HTTPStatus.OK, report.to_dict())
        return self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        url = urlparse(self.path)
        if url.path != "/api/render":
            return self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
        length = int(self.headers.get("Content-Length", "0"))
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
            html = render_html(payload)
        except (ValueError, TypeError) as exc:
            return self._json(HTTPStatus.BAD_REQUEST, {"error": f"bad report payload: {exc}"})
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Disposition", f'attachment; filename="dnssec-report-{payload.get("domain", "report")}.html"')
        self.send_header("Content-Length", str(len(html.encode())))
        self.end_headers()
        self.wfile.write(html.encode())


def default_auditor_factory(nameserver: str = DEFAULT_RESOLVER, port: int = 53, timeout: float = 4.0,
                            resolver_mode: str = "iterative"):
    def factory(params: Dict[str, str]) -> SecurityAuditor:
        client = DNSClient(params.get("nameserver") or nameserver, port=port, timeout=timeout)
        include_tamper = params.get("tamper", "1") != "0"
        return SecurityAuditor(DNSSECValidator(client), include_tamper=include_tamper, resolver_mode=resolver_mode)
    return factory


class DashboardServer:
    """Threaded HTTP server hosting the dashboard and the JSON API."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8053,
                 auditor_factory: Optional[Callable[[Dict[str, str]], SecurityAuditor]] = None) -> None:
        handler = type("BoundHandler", (DashboardHandler,), {"auditor_factory": staticmethod(auditor_factory or default_auditor_factory())})
        ThreadingHTTPServer.allow_reuse_address = True
        self.httpd = ThreadingHTTPServer((host, port), handler)
        self.host, self.port = self.httpd.server_address[0], self.httpd.server_address[1]
        self._thread: Optional[threading.Thread] = None

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/"

    def start(self) -> None:
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

    def serve_forever(self) -> None:
        self.httpd.serve_forever()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def serve_dashboard(host: str = "127.0.0.1", port: int = 8053, open_browser: bool = True,
                    nameserver: str = DEFAULT_RESOLVER, resolver_mode: str = "iterative") -> int:
    try:
        server = DashboardServer(host, port, default_auditor_factory(nameserver=nameserver, resolver_mode=resolver_mode))
    except OSError as exc:
        print(f"ERROR: cannot bind {host}:{port}: {exc}")
        return 3
    print(f"DNS Security Validator {__version__}")
    print(f"  dashboard : {server.url}")
    print(f"  API       : {server.url}api/audit?domain=example.com&type=A")
    print(f"  resolver  : {nameserver}   (Ctrl+C to stop)")
    if open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(server.url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.httpd.server_close()
        print("\nStopped.")
    return 0
