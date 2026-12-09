"""patch16: group repeated alerts and de-duplicate block requests (patches run_live.py).

Problem seen in the live run: one attack produced ~16 separate escalations and
3 block requests for the same IP.  This patch changes only run_live.py; agent.py
and its guardrails are untouched.

What it does, before the model is called for an alert:
  1. De-dup blocks: if a BLOCK was already queued for this source IP (and the IP
     is still in the queue file), later failed-login alerts from that IP are
     logged as "grouped" and are not sent to the model again.
  2. Grouping: for rules in GROUP_RULES (default: 5710) the first alert per
     (rule, source IP) in a window is handled normally; the rest of the window
     is logged as "grouped".  Exception: an alert whose failure counter has
     reached MIN_FAILED_FOR_BLOCK still goes to the model while no block is
     queued, so a real block is never lost.
  Rule 5712 is not grouped by default.  Grouped alerts are written to audit.log
  (event "grouped"), never silently dropped.  If the grouping code itself fails,
  the alert goes to the model as before (fail-open).

Env (all optional): GROUP_RULES=5710  GROUP_WINDOW_MIN=10  BLOCK_DEDUPE_MIN=60
                    QUEUE=pending.json   (GROUP_RULES= empty switches grouping off)
State is kept in memory only (restarting run_live.py resets it).

Run once, in the folder that holds run_live.py:   python3 patch16.py
(makes run_live.py.bak16 first)
"""
import shutil

p = "run_live.py"
s = open(p).read()
assert "patch16" not in s, "already patched"

a1 = "def handle(alert, raw_hit):\n"
assert s.count(a1) == 1, "def handle(alert, raw_hit) not found exactly once"

a2 = "        agent.run_agent(alert)\n        res = outcome(agent.ACTIONS)\n"
assert s.count(a2) == 1, "run_agent/outcome lines not found exactly once"

helpers = '''# ---- patch16: grouping + block de-duplication --------------------------------
import os as _os, time as _time
GROUP_RULES = set(x.strip() for x in _os.environ.get("GROUP_RULES", "5710").split(",") if x.strip())
GROUP_WINDOW_S = int(_os.environ.get("GROUP_WINDOW_MIN", "10")) * 60
BLOCK_DEDUPE_S = int(_os.environ.get("BLOCK_DEDUPE_MIN", "60")) * 60
_ESC = {}      # (rule, ip-or-agent) -> time the first alert of the window was handled
_QUEUED = {}   # ip -> time a block request was queued


def _pending_mentions(ip):
    try:
        with open(_os.environ.get("QUEUE", "pending.json")) as f:
            return ip in f.read()
    except OSError:
        return False


def _audit_grouped(alert, why):
    try:
        _s = getattr(agent, "_safe", str)
        agent.audit("grouped", {"alert_id": _s(alert.get("id", "")), "rule_id": _s(alert.get("rule_id")),
                                "srcip": _s(alert.get("srcip")), "failed_logins": alert.get("failed_logins"),
                                "why": why})
    except Exception:
        pass


def group_check(alert):
    """Return a result text if the alert is grouped, else None (= send it to the model)."""
    try:
        now = _time.time()
        ip = alert.get("srcip")
        rule = str(alert.get("rule_id"))
        failed = alert.get("failed_logins")
        if ip and failed is not None and ip in _QUEUED:
            if now - _QUEUED[ip] < BLOCK_DEDUPE_S and _pending_mentions(ip):
                _audit_grouped(alert, "block request for this IP is already queued")
                return "grouped (block request already queued)"
            _QUEUED.pop(ip, None)
        if rule in GROUP_RULES:
            key = (rule, ip or str(alert.get("agent")))
            first = _ESC.get(key)
            if first is not None and now - first < GROUP_WINDOW_S:
                try:
                    enough = failed is not None and int(failed) >= agent.MIN_FAILED_FOR_BLOCK
                except (TypeError, ValueError):
                    enough = False
                if not enough:
                    _audit_grouped(alert, f"repeat of rule {rule} from {key[1]} inside the window")
                    return "grouped (already escalated, repeated alert)"
    except Exception:
        pass
    return None


def group_record(alert, res):
    try:
        now = _time.time()
        ip = alert.get("srcip")
        rule = str(alert.get("rule_id"))
        if ip and str(res).startswith("BLOCK QUEUED"):
            _QUEUED[ip] = now
        if rule in GROUP_RULES:
            key = (rule, ip or str(alert.get("agent")))
            first = _ESC.get(key)
            if first is None or now - first >= GROUP_WINDOW_S:
                _ESC[key] = now
    except Exception:
        pass
# ---- end patch16 --------------------------------------------------------------


'''
s = s.replace(a1, helpers + a1)

b2 = ("        res = group_check(alert)\n"
      "        if res is None:\n"
      "            agent.run_agent(alert)\n"
      "            res = outcome(agent.ACTIONS)\n"
      "            group_record(alert, res)\n")
s = s.replace(a2, b2)

shutil.copy(p, "run_live.py.bak16")
open(p, "w").write(s)
compile(s, p, "exec")
print("patch16 applied (backup: run_live.py.bak16)")
