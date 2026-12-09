"""Run the whole chain in a loop: Wazuh Indexer -> adapter -> agent -> approval queue.

    export WAZUH_INDEXER_URL=https://<manager-ip>:9200
    export WAZUH_USER=<user>
    export WAZUH_PASS=<password>
    export WAZUH_INSECURE=1                 # lab only (self-signed certificate)
    python3 run_live.py                     # poll every 30 s, start from "now"
    python3 run_live.py --interval 10 --min-level 5
    python3 run_live.py --since-minutes 30  # replay the last 30 minutes first
    python3 run_live.py --once              # one cycle, then exit
    python3 run_live.py --from-file hits.json   # offline replay of saved hits

Every decision is written to audit.log by the agent. Block requests go to the
approval queue (pending.json); nothing is executed without approval, and
DRY_RUN in agent.py still applies. Stop with Ctrl+C.
"""
import argparse, datetime, json, sys, time

import agent
import wazuh_poller as wp
from wazuh_adapter import convert


def outcome(actions):
    text = " ".join(actions)
    if "block_ip(" in text and "QUEUED" in text:
        return "BLOCK QUEUED (waiting for approval)"
    if "block_ip(" in text and "REJECTED" in text:
        return "block rejected by code -> escalated"
    if "close_as_benign(" in text and "closed as benign" in text.lower():
        return "closed as benign"
    if "close_as_benign(" in text and "REJECTED" in text:
        return "close rejected by code -> escalated"
    if "escalate_to_human(" in text:
        return "escalated"
    return "no action recorded"


# ---- patch16: grouping + block de-duplication --------------------------------
import os as _os, time as _time
GROUP_RULES = set(x.strip() for x in _os.environ.get("GROUP_RULES", "5710").split(",") if x.strip())
GROUP_WINDOW_S = int(_os.environ.get("GROUP_WINDOW_MIN", "10")) * 60
BLOCK_DEDUPE_S = int(_os.environ.get("BLOCK_DEDUPE_MIN", "60")) * 60
_ESC = {}      # (rule, ip-or-agent) -> time the first alert of the window was handled
_QUEUED = {}   # ip -> time a block request was queued
_HIGH = {}     # (rule, ip-or-agent) -> last counter >= MIN_FAILED_FOR_BLOCK sent to the model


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
                    enough = failed is not None and int(failed) >= max(agent.MIN_FAILED_FOR_BLOCK, 2 * _HIGH.get(key, 0))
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
                _HIGH.pop(key, None)
            try:
                _f = int(alert.get("failed_logins"))
                if _f >= agent.MIN_FAILED_FOR_BLOCK:
                    _HIGH[key] = _f
            except (TypeError, ValueError):
                pass
    except Exception:
        pass
# ---- end patch16 --------------------------------------------------------------


def handle(alert, raw_hit):
    t = datetime.datetime.now().strftime("%H:%M:%S")
    try:
        res = group_check(alert)
        if res is None:
            agent.run_agent(alert)
            res = outcome(agent.ACTIONS)
            group_record(alert, res)
    except Exception as e:                      # Ollama down, bad alert, ...
        res = f"ERROR ({type(e).__name__}: {e}) -> not processed"
    print(f"[{t}] id={alert.get('id')} rule={alert.get('rule_id')} level={alert.get('level')} "
          f"src={alert.get('srcip')} count={alert.get('failed_logins')} => {res}", flush=True)


def cycle(args, st, seen):
    if args.from_file:
        hits = wp.fetch_file(args.from_file, st["last_ts"], args.min_level)
        o = json.load(open(args.from_file))
        all_hits = o["hits"]["hits"] if isinstance(o, dict) and "hits" in o else (
            o if isinstance(o, list) else [o])
    else:
        hits = wp.fetch_live(st["last_ts"], args.min_level, args.max_per_cycle)
        all_hits = None
    if not hits:
        return 0
    alerts = [convert(h) for h in hits]
    wp.add_counts(alerts, hits, all_hits)
    n = 0
    for a, h in zip(alerts, hits):
        a["id"] = a.get("id") or h.get("_id")
        if a["id"] in seen:
            continue
        seen.add(a["id"])
        handle(a, h)
        n += 1
    st["last_ts"] = max(h.get("_source", h).get("timestamp", "") for h in hits)
    wp.save_state(st)
    return n


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--interval", type=int, default=30)
    ap.add_argument("--min-level", type=int, default=3)
    ap.add_argument("--max-per-cycle", type=int, default=20)
    ap.add_argument("--since-minutes", type=int, default=0)
    ap.add_argument("--from-file")
    ap.add_argument("--once", action="store_true")
    args = ap.parse_args()

    st = wp.load_state()
    now = datetime.datetime.now(datetime.timezone.utc)
    if args.from_file:
        st = {"last_ts": ""}
    elif args.since_minutes:
        st["last_ts"] = (now - datetime.timedelta(minutes=args.since_minutes)).strftime(
            "%Y-%m-%dT%H:%M:%S.000+0000")
    elif "last_ts" not in st:
        st["last_ts"] = now.strftime("%Y-%m-%dT%H:%M:%S.000+0000")
    seen = set()
    print(f"run_live: start after {st['last_ts']}, min level {args.min_level}, "
          f"DRY_RUN={getattr(agent, 'DRY_RUN', '?')}. Ctrl+C to stop.", flush=True)
    try:
        while True:
            try:
                cycle(args, st, seen)
            except Exception as e:               # network drop: keep going
                print(f"cycle failed: {type(e).__name__}: {e}", flush=True)
            if args.once or args.from_file:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nstopped.")
