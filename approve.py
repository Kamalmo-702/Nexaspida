import sys, datetime
import agent

def line(r):
    return (f"#{r['id']} [{r['status']}] block {r['ip']} for {r['minutes']} min | "
            f"alert {r.get('alert_id')} | evidence {r.get('evidence')} | {r['time']}")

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
        rid = int(args[1])
        req = next((r for r in q if r.get("id") == rid), None)
        if req is None:
            print(f"no request #{rid}")
            return
        if req.get("status") != "pending":
            print(f"request #{rid} is already {req.get('status')}")
            return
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
        print(result)
    elif cmd == "clear":
        agent._save_queue([])
        print("queue cleared")
    else:
        print("usage: python approve.py [list | all | approve ID | reject ID | clear]")

main()
