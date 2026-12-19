"""auth.log triage: bruteforce bursts, password spray, account tampering, sudo abuse."""

import json
import re
from collections import defaultdict
from datetime import datetime

MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}

SYSLOG_TS = re.compile(r"^(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})")

FAILED_PASS = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from ([\d.a-fA-F:]+)")
ACCEPTED = re.compile(
    r"Accepted \S+ for (\S+) from ([\d.a-fA-F:]+)")
INVALID_USER = re.compile(r"Invalid user (\S+) from ([\d.a-fA-F:]+)")
USER_ADD = re.compile(r"(?:useradd|adduser)\[(\d+)\]: new user: name=([\w.-]+)")
SUDO_CMD = re.compile(
    r"(\S+) : .*COMMAND=(.*)$")
SESSION_OPEN = re.compile(
    r"session opened for user (\S+)")
CONN_CLOSED = re.compile(r"Received disconnect from ([\d.a-fA-F:]+)")


def parse_ts(line, year_hint=None):
    m = SYSLOG_TS.match(line)
    if not m:
        return None
    mon, day, hh, mm, ss = m.groups()
    year = year_hint or datetime.now().year
    try:
        return datetime(year, MONTHS[mon], int(day), int(hh), int(mm), int(ss))
    except ValueError:
        return None


def iter_events(path):
    """Yield (ts, kind, dict) for each recognizable auth event in a file."""
    with open(path, errors="replace") as fh:
        for line in fh:
            ts = parse_ts(line)
            if ts is None:
                continue
            if "Failed password" in line:
                m = FAILED_PASS.search(line)
                if m:
                    yield ts, "failed", {"user": m.group(1), "src": m.group(2)}
            elif "Accepted" in line and "for" in line:
                m = ACCEPTED.search(line)
                if m:
                    yield ts, "accepted", {"user": m.group(1), "src": m.group(2)}
            elif "Invalid user" in line:
                m = INVALID_USER.search(line)
                if m:
                    yield ts, "invalid", {"user": m.group(1), "src": m.group(2)}
            elif "new user" in line:
                m = USER_ADD.search(line)
                if m:
                    yield ts, "useradd", {"pid": m.group(1), "user": m.group(2)}
            elif "COMMAND=" in line:
                m = SUDO_CMD.search(line)
                if m:
                    yield ts, "sudo", {"user": m.group(1),
                                       "command": m.group(2).strip()}
            elif "session opened" in line:
                m = SESSION_OPEN.search(line)
                if m:
                    yield ts, "session", {"user": m.group(1)}


def detect_bursts(fails, window, threshold):
    """Sliding-window bruteforce detection per source ip.

    fails: list of (ts, src). Returns list of burst dicts.
    """
    by_src = defaultdict(list)
    for ts, src in fails:
        by_src[src].append(ts)
    bursts = []
    for src, times in by_src.items():
        times.sort()
        i = 0
        while i < len(times):
            j = i
            while j < len(times) and (times[j] - times[i]).total_seconds() <= window:
                j += 1
            count = j - i
            if count >= threshold:
                # merge contiguous bursts
                k = j
                while k < len(times) and (times[k] - times[k - 1]).total_seconds() <= window:
                    k += 1
                bursts.append({
                    "src": src,
                    "start": times[i].isoformat(),
                    "end": times[k - 1].isoformat(),
                    "attempts": k - i,
                })
                i = k
            else:
                i += 1
    return bursts


def detect_spray(fails, window, threshold=5):
    """Password spray: one src failing against many distinct users."""
    by_src = defaultdict(list)
    for ts, src, user in fails:
        by_src[src].append((ts, user))
    sprays = []
    for src, events in by_src.items():
        events.sort()
        users = defaultdict(list)
        for ts, user in events:
            users[user].append(ts)
        if len(users) >= threshold:
            sprays.append({
                "src": src,
                "distinct_users": len(users),
                "users": sorted(users)[:20],
                "attempts": len(events),
            })
    return sprays


def analyze(paths, window=120, threshold=10):
    failed = []        # (ts, src)
    spray = []         # (ts, src, user)
    accepted = []
    useradds = []
    sudos = []
    sessions = defaultdict(int)

    for path in paths:
        for ts, kind, ev in iter_events(path):
            if kind == "failed":
                failed.append((ts, ev["src"]))
                spray.append((ts, ev["src"], ev["user"]))
            elif kind == "invalid":
                spray.append((ts, ev["src"], ev["user"]))
            elif kind == "accepted":
                accepted.append({"ts": ts.isoformat(), **ev})
            elif kind == "useradd":
                useradds.append({"ts": ts.isoformat(), **ev})
            elif kind == "sudo":
                sudos.append({"ts": ts.isoformat(), **ev})
            elif kind == "session":
                sessions[ev["user"]] += 1

    return {
        "total_failed": len(failed),
        "total_accepted": len(accepted),
        "sources": sorted({s for _, s in failed}),
        "bursts": detect_bursts(failed, window, threshold),
        "spray": detect_spray(spray, window),
        "users_created": useradds,
        "sudo_commands": len(sudos),
        "top_sudo": sorted(
            ({"user": u, "count": c} for u, c in
             _count_by(sudos, "user").items()),
            key=lambda x: -x["count"])[:10],
        "accepted_logins": accepted[:50],
        "sessions_per_user": dict(sessions),
    }


def _count_by(items, key):
    out = defaultdict(int)
    for it in items:
        out[it[key]] += 1
    return out


def run(args):
    report = analyze(args.paths, args.window, args.threshold)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    print(f"authlog triage: {len(args.paths)} file(s)")
    print(f"  failed attempts : {report['total_failed']} from {len(report['sources'])} source(s)")
    print(f"  accepted logins : {report['total_accepted']}")
    print(f"  accounts created: {len(report['users_created'])}")
    print(f"  sudo commands   : {report['sudo_commands']}")
    for b in report["bursts"]:
        print(f"  [BURST] {b['src']} x{b['attempts']}  {b['start']} -> {b['end']}")
    for s in report["spray"]:
        print(f"  [SPRAY] {s['src']} targeted {s['distinct_users']} users ({s['attempts']} attempts)")
    for u in report["users_created"]:
        print(f"  [USER+] {u['ts']} name={u['user']} (pid {u['pid']})")
    for t in report["top_sudo"]:
        print(f"  [SUDO ] {t['user']} ran {t['count']} command(s)")
    if not report["bursts"] and not report["spray"]:
        print("  no bruteforce bursts or spray patterns detected")
    return 0
