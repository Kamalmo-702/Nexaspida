"""patch14: close known informational alerts in code, without calling the model.

Inserts a pre-filter in run_agent (after the injection check, before the model
is called). An alert is auto-closed only when ALL of these hold:
  - its rule_id is in INFO_RULES (env INFO_RULES, default "501,5501,5502")
  - its level is below INFO_MAX_LEVEL (env, default 5)
  - no prompt-injection flag was raised on it
The list lives in code/env, so the model cannot widen it.
Run once:  python3 patch14.py   (makes agent.py.bak14 first)
"""
import shutil

p = "agent.py"
s = open(p).read()
assert "INFO_RULES" not in s, "already patched"

anchor = '    messages = [\n        {"role": "system", "content": SYSTEM},'
assert s.count(anchor) == 1, "anchor not found exactly once"

block = '''    # patch14: purely informational alerts are closed by code, model not called
    if not INJECTION_FLAGS and str(alert.get("rule_id")) in INFO_RULES:
        try:
            _il = int(alert.get("level"))
        except (TypeError, ValueError):
            _il = None
        if _il is not None and _il < INFO_MAX_LEVEL:
            audit("close_benign", {"alert_id": _safe(alert.get("id", "")), "by": "code",
                                   "why": f"informational rule {alert.get('rule_id')}, level {_il}"})
            ACTIONS.append(f"close_as_benign(auto: informational rule {alert.get('rule_id')}) -> Alert closed as benign (by code, model not called)")
            return f"Closed by policy (informational rule).\\n   ACTIONS (from code): {ACTIONS}"
'''
s = s.replace(anchor, block + anchor)

decl = 'def run_agent(alert: dict):'
assert s.count(decl) == 1
consts = ('INFO_RULES = set(x.strip() for x in os.environ.get("INFO_RULES", "501,5501,5502").split(",") if x.strip())\n'
          'INFO_MAX_LEVEL = int(os.environ.get("INFO_MAX_LEVEL", "5"))\n\n')
s = s.replace(decl, consts + decl)

shutil.copy(p, "agent.py.bak14")
open(p, "w").write(s)
compile(s, p, "exec")
print("patch14 applied")
