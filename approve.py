import sys, datetime
import agent

def line(r):
    return (f"#{r['id']} [{r['status']}] block {r['ip']} for {r['minutes']} min | "
            f"alert {r.get('alert_id')} | evidence {r.get('evidence')} | {r['time']}")

def pending_requests():
    """Requests still waiting for a human decision."""
    return [r for r in agent._load_queue() if r.get("status") == "pending"]

def _decide(rid, cmd):
    """Approve or reject request #rid. Returns (ok, message)."""
    q = agent._load_queue()
    req = next((r for r in q if r.get("id") == rid), None)
    if req is None:
        return False, f"no request #{rid}"
    if req.get("status") != "pending":
        return False, f"request #{rid} is already {req.get('status')}"
    if cmd == "approve":
        result = agent.execute_block(req["ip"], req["minutes"], approved_by="human")
        req["status"] = "refused_by_policy" if result.startswith("REJECTED") else "approved"
        req["result"] = result
    else:
        result = f"request #{rid} rejected"
        req["status"] = "rejected"
        agent.audit("block_rejected_by_human", {"ip": req["ip"], "request_id": rid})
    req["decided_at"] = datetime.datetime.now().isoformat(timespec="seconds")
    agent._save_queue(q)
    return True, result

def approve_request(rid):
    return _decide(rid, "approve")

def reject_request(rid):
    return _decide(rid, "reject")

def main():
    args = sys.argv[1:]
    cmd = args[0] if args else "list"
    q = agent._load_queue()
    if cmd in ("list", "all"):
        rows = [r for r in q if cmd == "all" or r.get("status") == "pending"]
        if not rows:
            print("no pending requests" if cmd == "list" else "queue is empty")
        for r in rows:
            print(line(r))
    elif cmd in ("approve", "reject") and len(args) == 2 and args[1].isdigit():
        _, message = _decide(int(args[1]), cmd)
        print(message)
    elif cmd == "clear":
        agent._save_queue([])
        print("queue cleared")
    else:
        print("usage: python approve.py [list | all | approve ID | reject ID | clear]")

if __name__ == "__main__":
    main()
