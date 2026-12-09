# =============================================================================
# approve_gui.py: local web GUI for the block-approval queue (pending.json).
#
# WARNING: LOCAL-ONLY TOOL, NO AUTHENTICATION.
# Anyone who can reach this server can approve or reject block requests.
# It binds to 127.0.0.1 only and must NEVER be exposed beyond localhost:
# do not change the host to 0.0.0.0, do not put it behind a reverse proxy,
# and do not port-forward it.
#
# All approve/reject logic lives in approve.py; this file is only a UI layer.
# DRY_RUN and the policy re-checks in agent.execute_block apply unchanged.
#
# Run:  python approve_gui.py [--port 5000]     (or APPROVE_GUI_PORT=5000)
# =============================================================================
import argparse, os, re
from collections import deque

from flask import Flask, abort, jsonify, render_template_string, request

import agent
import approve

HOST = "127.0.0.1"  # never 0.0.0.0, see warning above
AUDIT_LINES = 20
MAX_LOG_MATCHES = 200  # cap for the per-request log panel

app = Flask(__name__)

PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SOC agent: block approvals</title>
<style>
  :root {
    --bg: #0f1729;          /* page background: dark navy */
    --side: #0a1020;        /* sidebar / deepest panels */
    --panel: #16213a;       /* cards */
    --line: #263553;        /* borders */
    --accent: #3595f9;      /* blue accent */
    --teal: #14b8c4;        /* teal accent */
    --text: #d8e0ee; --muted: #8a97b0;
    --alert: #ff6b3d; --alert-soft: rgba(255, 107, 61, .10);
  }
  * { box-sizing: border-box; }
  body { font-family: system-ui, sans-serif; margin: 0; background: var(--bg); color: var(--text); }
  :focus-visible { outline: 2px solid var(--teal); outline-offset: 2px; }

  .side { position: fixed; inset: 0 auto 0 0; width: 72px; background: var(--side);
          border-right: 1px solid var(--line); display: flex; flex-direction: column;
          align-items: center; padding-top: .9rem; gap: .2rem; }
  .side svg { display: block; }
  .side b { color: var(--teal); font-size: .8rem; letter-spacing: .12em; }
  .side .nav { margin-top: 1.2rem; width: 100%; border-left: 3px solid var(--accent);
               background: rgba(53, 149, 249, .12); color: #9cc9ff; font-size: .7rem;
               text-align: center; padding: .55rem 0; }

  .wrap { margin-left: 72px; }
  .topbar { height: 56px; background: #121c33; border-bottom: 1px solid var(--line);
            display: flex; align-items: center; gap: .8rem; padding: 0 1.5rem; }
  .topbar h1 { font-size: 1.1rem; margin: 0; font-weight: 600; color: #fff; }
  .topbar .crumb { color: var(--muted); font-size: .85rem; }
  .topbar .pill { margin-left: auto; font-size: .75rem; color: var(--teal);
                  border: 1px solid rgba(20, 184, 196, .5); border-radius: 999px; padding: .15rem .65rem; }
  main { max-width: 920px; margin: 0 auto; padding: 1.4rem 1.2rem 3rem; }
  h2 { font-size: 1rem; margin-top: 2.2rem; color: #9cc9ff; font-weight: 600;
       border-bottom: 1px solid var(--line); padding-bottom: .4rem; }

  .banner { display: flex; align-items: center; gap: .6rem; background: rgba(255, 184, 77, .08);
            border: 1px solid rgba(255, 184, 77, .35); border-left: 4px solid #ffb84d;
            border-radius: 6px; padding: .7rem 1rem; color: #ffd48a; font-size: .92rem; }
  .banner .icon { font-size: 1.2rem; line-height: 1; }
  .banner .dot { width: .6rem; height: .6rem; border-radius: 50%; background: #ffb84d;
                 box-shadow: 0 0 0 3px rgba(255, 184, 77, .25); flex: none; }
  .banner code { background: rgba(255, 184, 77, .15); padding: .05rem .35rem; border-radius: 4px; }

  .count { color: var(--muted); margin: 1.2rem 0 .4rem; font-size: .88rem; }
  .card { background: var(--panel); border: 1px solid var(--line); border-left: 4px solid var(--alert);
          border-radius: 6px; margin: .9rem 0; overflow: hidden; cursor: pointer;
          transition: border-color .15s, box-shadow .15s; }
  .card:hover { border-color: #34507a; border-left-color: var(--alert);
                box-shadow: 0 0 0 1px rgba(53, 149, 249, .25); }
  .card-head { display: flex; justify-content: space-between; align-items: center; gap: 1rem;
               background: var(--alert-soft); border-bottom: 1px solid var(--line); padding: .55rem 1rem; }
  .card-head strong { color: var(--alert); letter-spacing: .03em; font-size: .9rem; }
  .card-head span { color: var(--muted); font-size: .82rem; }
  .chev { display: inline-block; color: var(--teal); transition: transform .15s; margin-right: .4rem; }
  .card.open .chev { transform: rotate(90deg); }
  .card-body { padding: .9rem 1rem 1rem; }
  .card dl { display: grid; grid-template-columns: 11rem 1fr; gap: .45rem .8rem; margin: 0 0 1rem; }
  .card dt { font-weight: 600; font-size: .88rem; }
  .card dd { margin: 0; overflow-wrap: anywhere; }
  /* same field hues as the light theme, lightened for a dark background */
  dt.f-alert    { color: #b197fc; }
  dt.f-rule     { color: #74c0fc; }
  dt.f-ip       { color: #66d9e8; }
  dt.f-evidence { color: #ff8c5a; }
  dt.f-reason   { color: #9775fa; }
  dt.f-duration { color: #e599f7; }
  .ip { font-family: ui-monospace, monospace; font-weight: 600; color: #fff; }
  .missing { color: #64708a; font-style: italic; }

  .badge { display: inline-block; padding: .1rem .6rem; border-radius: 999px; font-weight: 600;
           font-size: .85rem; border: 1px solid; }
  .b-green { color: #69db7c; background: rgba(81, 207, 102, .12); border-color: rgba(81, 207, 102, .45); }
  .b-amber { color: #ffc078; background: rgba(255, 169, 77, .12); border-color: rgba(255, 169, 77, .45); }
  .b-red   { color: #ff8787; background: rgba(255, 107, 107, .12); border-color: rgba(255, 107, 107, .45); }

  .actions { display: flex; gap: .7rem; }
  button { font: inherit; font-weight: 600; padding: .6rem 1.6rem; border-radius: 8px;
           border: 2px solid; cursor: pointer; transition: background .15s, color .15s; }
  button:disabled { opacity: .5; cursor: wait; }
  .approve { background: #2f9e44; border-color: #2f9e44; color: #fff; }
  .approve:hover:not(:disabled) { background: #37b24d; border-color: #37b24d; }
  .reject  { background: transparent; border-color: #ff6b6b; color: #ff6b6b; }
  .reject:hover:not(:disabled) { background: #e03131; border-color: #e03131; color: #fff; }

  .logs { border-top: 1px solid var(--line); background: var(--side); padding: .7rem 1rem 1rem; cursor: auto; }
  .logs-head { color: var(--teal); font-size: .8rem; margin-bottom: .5rem; }
  .logs pre { margin: 0; max-height: 320px; overflow: auto; border: 1px solid var(--line);
              border-top: 1px solid var(--line); background: #070c18; }

  .empty { background: var(--panel); border: 1px dashed #34507a; border-radius: 6px; padding: 1.2rem;
           color: var(--muted); text-align: center; }
  pre { background: var(--side); color: #c3cde0; padding: 1rem; border-radius: 6px; overflow-x: auto;
        font-family: ui-monospace, monospace; font-size: .78rem; line-height: 1.45;
        border: 1px solid var(--line); border-top: 3px solid var(--accent); white-space: pre; }

  @media (max-width: 640px) {
    .side { display: none; }
    .wrap { margin-left: 0; }
    .card dl { grid-template-columns: 1fr; gap: .1rem; }
    .card dd { margin-bottom: .4rem; }
  }
</style>
</head>
<body>
<nav class="side" aria-label="SOC">
  <svg viewBox="0 0 24 24" width="32" height="32" aria-hidden="true">
    <path d="M12 2 4 5v6c0 5.2 3.4 9.5 8 11 4.6-1.5 8-5.8 8-11V5l-8-3z" fill="rgba(20,184,196,.15)"
          stroke="#14b8c4" stroke-width="1.6" stroke-linejoin="round"/>
    <path d="m8.5 12 2.4 2.4 4.6-4.8" fill="none" stroke="#14b8c4" stroke-width="1.8"
          stroke-linecap="round" stroke-linejoin="round"/>
  </svg>
  <b>SOC</b>
  <div class="nav">Approvals</div>
</nav>
<div class="wrap">
<header class="topbar">
  <h1>Block approval queue</h1><span class="crumb">SOC agent &rsaquo; human review</span>
  <span class="pill">127.0.0.1 only</span>
</header>
<main>
<div class="banner" role="status">
  <span class="dot"></span><span class="icon">&#9888;</span>
  <span>Local-only tool, no authentication. <code>DRY_RUN = {{ dry_run }}</code></span>
</div>

{% macro field(value) -%}
  {%- if value is none or value == "" -%}<span class="missing">not recorded</span>
  {%- else -%}{{ value }}{%- endif -%}
{%- endmacro %}

{% macro badge(value, low, high, suffix="") -%}
  {%- if value is number -%}
    <span class="badge {{ 'b-green' if value < low else ('b-amber' if value <= high else 'b-red') }}">{{ value }}{{ suffix }}</span>
  {%- else -%}{{ field(value) }}{{ suffix if value }}{%- endif -%}
{%- endmacro %}

<p class="count">{{ pending|length }} pending request{{ '' if pending|length == 1 else 's' }}</p>
{% for r in pending %}
<div class="card" data-id="{{ r.id }}">
  <div class="card-head" role="button" tabindex="0" aria-expanded="false" aria-controls="logs-{{ r.id }}"
       title="Show / hide related audit.log lines">
    <strong><span class="chev">&#9656;</span>&#9632; BLOCK REQUEST #{{ r.id }}</strong>
    <span>queued {{ r.time }}</span>
  </div>
  <div class="card-body">
  <dl>
    <dt class="f-alert">Alert id</dt><dd>{{ field(r.alert_id) }}</dd>
    <dt class="f-rule">Rule</dt><dd>{{ field(r.rule or r.rule_description or r.rule_id) }}</dd>
    <dt class="f-ip">Source IP</dt><dd class="ip">{{ field(r.ip) }}</dd>
    <dt class="f-evidence">Evidence count</dt><dd>{{ badge(r.evidence, 10, 50) }}</dd>
    <dt class="f-reason">Model's reason</dt><dd>{{ field(r.reason) }}</dd>
    <dt class="f-duration">Requested duration</dt><dd>{{ badge(r.minutes, 15, 30, " min") }}</dd>
  </dl>
  <div class="actions">
    <button class="approve" data-action="approve" data-id="{{ r.id }}">&#10003; Approve</button>
    <button class="reject" data-action="reject" data-id="{{ r.id }}">&#10007; Reject</button>
  </div>
  </div>
  <div class="logs" id="logs-{{ r.id }}" hidden>
    <div class="logs-head"></div>
    <pre></pre>
  </div>
</div>
{% else %}
<p class="empty">No pending requests.</p>
{% endfor %}

<h2>Recent audit.log (last {{ audit_lines|length }}, newest first)</h2>
<pre>{% for l in audit_lines %}{{ l }}
{% else %}(audit.log is empty or missing){% endfor %}</pre>
</main>
</div>

<script>
document.querySelectorAll("button[data-action]").forEach(function (btn) {
  btn.addEventListener("click", async function () {
    var action = btn.dataset.action, id = btn.dataset.id;
    if (!confirm(action.charAt(0).toUpperCase() + action.slice(1) + " request #" + id + "?")) return;
    btn.parentElement.querySelectorAll("button").forEach(function (b) { b.disabled = true; });
    try {
      var resp = await fetch("/api/" + action + "/" + id, {
        method: "POST", headers: {"Content-Type": "application/json"}, body: "{}"
      });
      var data = await resp.json();
      alert(data.message);
    } catch (e) {
      alert("Request failed: " + e);
    }
    location.reload();
  });
});

// Expand / collapse a card to show its related audit.log lines (read-only GET, fetched on expand).
async function toggleCard(card) {
  var head = card.querySelector(".card-head"), panel = card.querySelector(".logs");
  var title = panel.querySelector(".logs-head"), pre = panel.querySelector("pre");
  if (card.classList.toggle("open") === false) {
    panel.hidden = true;
    head.setAttribute("aria-expanded", "false");
    return;
  }
  panel.hidden = false;
  head.setAttribute("aria-expanded", "true");
  title.textContent = "Loading related audit.log lines…";
  pre.textContent = "";
  try {
    var resp = await fetch("/logs/" + card.dataset.id);
    if (!resp.ok) throw new Error("HTTP " + resp.status);
    var data = await resp.json();
    var what = data.terms.length ? data.terms.join(" or ") : "(no IP or alert id recorded)";
    title.textContent = data.total + " audit.log line" + (data.total === 1 ? "" : "s") +
      " mentioning " + what + ", newest first" +
      (data.truncated ? " (showing newest " + data.lines.length + ")" : "");
    pre.textContent = data.lines.length ? data.lines.join("\\n") : "(no matching lines)";
  } catch (e) {
    title.textContent = "Could not load related log lines: " + e.message;
  }
}

document.querySelectorAll(".card").forEach(function (card) {
  card.addEventListener("click", function (e) {
    // Buttons keep their own behaviour; clicks inside the log panel don't collapse it.
    if (e.target.closest("button, .logs")) return;
    if (window.getSelection().toString()) return;  // user was selecting text
    toggleCard(card);
  });
  card.querySelector(".card-head").addEventListener("keydown", function (e) {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggleCard(card); }
  });
});
</script>
</body>
</html>"""


def _tail_audit(n=AUDIT_LINES):
    """Last n lines of the audit log the agent writes to, newest first."""
    try:
        with open(agent.LOG_FILE, encoding="utf-8", errors="replace") as f:
            lines = deque((l.rstrip("\n") for l in f), maxlen=n)
    except OSError:
        return []
    return list(reversed(lines))


@app.before_request
def _local_only():
    # Defence in depth on top of binding to 127.0.0.1:
    # - Host check blocks DNS-rebinding pages from talking to this server.
    # - POSTs must be same-origin JSON, so another site open in the browser
    #   cannot submit an approve/reject on your behalf.
    host = (request.host or "").rsplit(":", 1)[0]
    if host not in ("127.0.0.1", "localhost"):
        abort(403)
    if request.method == "POST":
        origin = request.headers.get("Origin")
        if origin and origin not in (f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"):
            abort(403)
        if not request.is_json:
            abort(415)


@app.get("/")
def index():
    return render_template_string(
        PAGE,
        pending=approve.pending_requests(),
        audit_lines=_tail_audit(),
        dry_run=agent.DRY_RUN,
    )


@app.get("/logs/<int:rid>")
def request_logs(rid):
    """Read-only: audit.log lines that mention request #rid's source IP or alert id, newest first."""
    req = next((r for r in agent._load_queue() if r.get("id") == rid), None)
    if req is None:
        abort(404)
    terms = [str(v) for v in (req.get("ip"), req.get("alert_id")) if v not in (None, "")]
    if not terms:
        return jsonify(lines=[], total=0, truncated=False, terms=[])
    # Whole-value match only, so 198.51.100.4 does not also match 198.51.100.41.
    pattern = re.compile("|".join(
        r"(?<![\w.-])" + re.escape(t) + r"(?![\w-]|\.\w)" for t in terms))
    matches, total = deque(maxlen=MAX_LOG_MATCHES), 0
    try:
        with open(agent.LOG_FILE, encoding="utf-8", errors="replace") as f:
            for line in f:
                if pattern.search(line):
                    total += 1
                    matches.append(line.rstrip("\n"))
    except OSError:
        pass
    return jsonify(lines=list(reversed(matches)), total=total,
                   truncated=total > len(matches), terms=terms)


@app.post("/api/<action>/<int:rid>")
def decide(action, rid):
    if action == "approve":
        ok, message = approve.approve_request(rid)
    elif action == "reject":
        ok, message = approve.reject_request(rid)
    else:
        abort(404)
    return jsonify(ok=ok, message=message), (200 if ok else 409)


PORT = 5000

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Local-only web GUI for the block-approval queue.")
    parser.add_argument("--port", type=int, default=int(os.environ.get("APPROVE_GUI_PORT", "5000")))
    PORT = parser.parse_args().port
    print(f"approve_gui: http://{HOST}:{PORT}/  (local-only, no authentication)")
    # threaded=False: one request at a time, so two clicks can't race on pending.json.
    app.run(host=HOST, port=PORT, debug=False, threaded=False)
