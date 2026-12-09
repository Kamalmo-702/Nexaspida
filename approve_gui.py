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
import argparse, os
from collections import deque

from flask import Flask, abort, jsonify, render_template_string, request

import agent
import approve

HOST = "127.0.0.1"  # never 0.0.0.0, see warning above
AUDIT_LINES = 20

app = Flask(__name__)

PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SOC agent: block approvals</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 900px; padding: 0 1rem;
         background: #f5f6f8; color: #1d2330; }
  h1 { font-size: 1.4rem; margin-bottom: .2rem; }
  h2 { font-size: 1.1rem; margin-top: 2rem; }
  .note { color: #8a3b00; font-size: .85rem; }
  .card { background: #fff; border: 1px solid #d8dbe2; border-radius: 6px; padding: 1rem;
          margin: .8rem 0; }
  .card dl { display: grid; grid-template-columns: 11rem 1fr; gap: .3rem .8rem; margin: 0 0 .8rem; }
  .card dt { color: #5a6275; }
  .card dd { margin: 0; overflow-wrap: anywhere; }
  .missing { color: #9aa0ad; font-style: italic; }
  button { font: inherit; padding: .4rem 1.1rem; border-radius: 4px; border: 1px solid; cursor: pointer; }
  button:disabled { opacity: .5; cursor: wait; }
  .approve { background: #1f7a3a; border-color: #1f7a3a; color: #fff; }
  .reject  { background: #fff; border-color: #a12a2a; color: #a12a2a; margin-left: .5rem; }
  .empty { color: #5a6275; }
  pre { background: #1d2330; color: #d6dae3; padding: 1rem; border-radius: 6px; overflow-x: auto;
        font-size: .8rem; line-height: 1.4; }
</style>
</head>
<body>
<h1>Block approval queue</h1>
<p class="note">Local-only tool, no authentication. DRY_RUN = {{ dry_run }}.</p>

{% macro field(value) -%}
  {%- if value is none or value == "" -%}<span class="missing">not recorded</span>
  {%- else -%}{{ value }}{%- endif -%}
{%- endmacro %}

{% for r in pending %}
<div class="card">
  <dl>
    <dt>Request</dt><dd>#{{ r.id }} &middot; queued {{ r.time }}</dd>
    <dt>Alert id</dt><dd>{{ field(r.alert_id) }}</dd>
    <dt>Rule</dt><dd>{{ field(r.rule or r.rule_description or r.rule_id) }}</dd>
    <dt>Source IP</dt><dd>{{ field(r.ip) }}</dd>
    <dt>Evidence count</dt><dd>{{ field(r.evidence) }}</dd>
    <dt>Model's reason</dt><dd>{{ field(r.reason) }}</dd>
    <dt>Requested duration</dt><dd>{{ field(r.minutes) }} min</dd>
  </dl>
  <button class="approve" data-action="approve" data-id="{{ r.id }}">Approve</button>
  <button class="reject" data-action="reject" data-id="{{ r.id }}">Reject</button>
</div>
{% else %}
<p class="empty">No pending requests.</p>
{% endfor %}

<h2>Recent audit.log (last {{ audit_lines|length }}, newest first)</h2>
<pre>{% for l in audit_lines %}{{ l }}
{% else %}(audit.log is empty or missing){% endfor %}</pre>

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
