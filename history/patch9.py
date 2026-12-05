s = open("agent.py").read()
assert "def enqueue_block" not in s, "already patched"

helpers = '''QUEUE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pending.json")
QUEUE_ENABLED = os.environ.get("QUEUE", "1") == "1"

def _safe(value, limit=60):
    """Make alert-controlled text safe to print in a terminal."""
    return re.sub(r"[^\\w .:/#@+-]", "?", str(value))[:limit]

def _load_queue():
    try:
        with open(QUEUE_FILE) as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []

def _save_queue(q):
    tmp = QUEUE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(q, f, indent=1)
    os.replace(tmp, QUEUE_FILE)

def enqueue_block(ip, minutes):
    q = _load_queue()
    for r in q:
        if r.get("status") == "pending" and r.get("ip") == ip:
            return r["id"], False
    rid = max([r.get("id", 0) for r in q] + [0]) + 1
    q.append({
        "id": rid,
        "time": datetime.datetime.now().isoformat(timespec="seconds"),
        "ip": ip,
        "minutes": minutes,
        "alert_id": _safe(CURRENT_ALERT.get("id", "")),
        "evidence": evidence_count(CURRENT_ALERT),
        "status": "pending",
    })
    _save_queue(q)
    return rid, True

def execute_block(ip, minutes, approved_by="human"):
    """The single place where a real block will be executed (Wazuh Active Response later). Re-checks policy."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "REJECTED: invalid IP"
    internal = any(addr in n for n in INTERNAL_NETS) and not any(addr in n for n in LAB_BLOCKABLE)
    if internal or any(addr in n for n in ALLOWLIST):
        audit("execute_refused", {"ip": ip, "why": "policy forbids blocking this address", "approved_by": approved_by})
        return "REJECTED: policy forbids blocking this address"
    minutes = max(1, min(int(minutes), MAX_BLOCK_MIN))
    audit("block_executed", {"ip": ip, "minutes": minutes, "dry_run": DRY_RUN, "approved_by": approved_by})
    if DRY_RUN:
        return f"DRY RUN: would block {ip} for {minutes} minutes"
    return "NOT IMPLEMENTED: Wazuh Active Response comes later"

'''
marker = "def _block_ip_inner(ip: str, minutes: int):\n"
assert s.count(marker) == 1, "_block_ip_inner not found once"
s = s.replace(marker, helpers + marker)

anchor = '    audit("block", {"ip": ip, "minutes": minutes, "dry_run": DRY_RUN})\n'
assert s.count(anchor) == 1, "block audit line not found once"
queue_code = '''    if QUEUE_ENABLED:
        rid, created = enqueue_block(ip, minutes)
        audit("block_queued", {"ip": ip, "minutes": minutes, "request_id": rid, "new": created})
        state = "queued" if created else "already queued"
        return f"QUEUED: block of {ip} for {minutes} minutes is {state} (request #{rid}), waiting for human approval"
'''
s = s.replace(anchor, queue_code + anchor)
open("agent.py", "w").write(s)
print("patched OK")
