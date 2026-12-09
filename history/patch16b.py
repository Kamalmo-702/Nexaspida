"""patch16b: refine patch16 (run after patch16).

In the replay, alerts whose failure counter was already >= MIN_FAILED_FOR_BLOCK all went
to the model while no block was queued, so one burst still gave 5-7 escalations.
Now such an alert goes to the model only if its counter is at least twice the counter
of the last one that was sent (first one: >= MIN_FAILED_FOR_BLOCK).  So 12 -> 24 -> 48 ...
A real block is still reconsidered when the attack keeps growing; the noise stops.

Run once, in the folder that holds run_live.py:   python3 patch16b.py
(makes run_live.py.bak16b first)
"""
import shutil

p = "run_live.py"
s = open(p).read()
assert "patch16" in s, "patch16 is not applied yet"
assert "_HIGH" not in s, "already patched"

def sub(s, old, new):
    assert s.count(old) == 1, f"anchor not found exactly once: {old[:50]!r}"
    return s.replace(old, new)

s = sub(s, "_QUEUED = {}   # ip -> time a block request was queued\n",
           "_QUEUED = {}   # ip -> time a block request was queued\n"
           "_HIGH = {}     # (rule, ip-or-agent) -> last counter >= MIN_FAILED_FOR_BLOCK sent to the model\n")

s = sub(s, "int(failed) >= agent.MIN_FAILED_FOR_BLOCK\n",
           "int(failed) >= max(agent.MIN_FAILED_FOR_BLOCK, 2 * _HIGH.get(key, 0))\n")

s = sub(s, "            if first is None or now - first >= GROUP_WINDOW_S:\n                _ESC[key] = now\n",
           "            if first is None or now - first >= GROUP_WINDOW_S:\n"
           "                _ESC[key] = now\n"
           "                _HIGH.pop(key, None)\n"
           "            try:\n"
           "                _f = int(alert.get(\"failed_logins\"))\n"
           "                if _f >= agent.MIN_FAILED_FOR_BLOCK:\n"
           "                    _HIGH[key] = _f\n"
           "            except (TypeError, ValueError):\n"
           "                pass\n")

shutil.copy(p, "run_live.py.bak16b")
open(p, "w").write(s)
compile(s, p, "exec")
print("patch16b applied (backup: run_live.py.bak16b)")
