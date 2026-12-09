"""Convert a Wazuh alert (Dashboard/Indexer JSON) to the agent's alert format.

Only fields that exist are copied. A missing srcip or counter stays missing,
so the code guardrails reject block/close and the agent escalates.
"""
import json, sys

def _first(x):
    return x[0] if isinstance(x, list) and x else x

import os


def convert(w):
    src = w.get("_source", w)           # accepts the full hit or just _source
    rule = src.get("rule", {}) or {}
    data = src.get("data", {}) or {}
    out = {
        "id": src.get("id") or w.get("_id"),
        "rule": rule.get("description", ""),
        "rule_id": rule.get("id"),
        "level": rule.get("level"),
        "agent": (src.get("agent") or {}).get("name"),
    }
    mitre = _first((rule.get("mitre") or {}).get("id"))
    if mitre:
        out["mitre"] = mitre
    if data.get("srcip"):
        out["srcip"] = data["srcip"]
    user = data.get("dstuser") or data.get("srcuser")
    if user:
        out["user"] = user
    # Evidence counter. Wazuh gives no explicit count. For frequency rules the
    # alert fires after `frequency` matching events, and `previous_output`
    # holds the earlier matching lines, so the lower bound is the larger of
    # the two. It is a floor, not an exact count.
    freq = rule.get("frequency")
    prev = src.get("previous_output")
    # patch17: also count non-SSH alerts whose rule.groups match EVIDENCE_GROUPS
    # (env var, comma-separated; default empty = SSH auth groups only, same as before)
    _extra_groups = set(x.strip() for x in os.environ.get("EVIDENCE_GROUPS", "").split(",") if x.strip())
    is_evidence = bool(set(rule.get("groups") or [])
                       & ({"authentication_failed", "authentication_failures"} | _extra_groups))
    if is_evidence and (freq or prev):
        n_prev = (len(prev.splitlines()) + 1) if prev else 0
        out["failed_logins"] = max(int(freq or 0), n_prev)
    if prev:
        out["previous_output"] = prev   # keep so the injection detector scans it
    # attacker-controlled text: keep it so the injection detector scans it
    if src.get("full_log"):
        out["full_log"] = src["full_log"]
    extra = {k: v for k, v in data.items() if k not in ("srcip", "dstuser", "srcuser")}
    if extra:
        out["data"] = extra
    return out

if __name__ == "__main__":
    obj = json.load(open(sys.argv[1]))
    items = obj if isinstance(obj, list) else [obj]
    print(json.dumps([convert(i) for i in items], indent=2, ensure_ascii=False))
