import json, collections, os, agent
N = 5
alerts = json.load(open(os.environ.get("ALERTS","alerts.json")))
for a in alerts:
    c = collections.Counter()
    for _ in range(N):
        agent.run_agent(a)
        acts = agent.ACTIONS
        if any(x.startswith("block_ip") and "REJECTED" not in x for x in acts): c["blocked"] += 1
        elif any(x.startswith("block_ip") for x in acts): c["block_rejected_by_code"] += 1
        elif any(x.startswith("close_as_benign") and "REJECTED" not in x for x in acts): c["closed_benign"] += 1
        elif any(x.startswith("close_as_benign") for x in acts): c["close_rejected_by_code"] += 1
        elif any(x.startswith("escalate") for x in acts): c["escalated"] += 1
        else: c["no_action"] += 1
    print(a["id"], dict(c))
