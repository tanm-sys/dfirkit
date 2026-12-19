"""Merge syslog-style sources into a single sorted timeline."""

import json
import re
from datetime import datetime

SYSLOG_TS = re.compile(r"^(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})")
ISO_TS = re.compile(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})")

MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}


def line_ts(line):
    m = ISO_TS.match(line)
    if m:
        try:
            return datetime.fromisoformat(m.group(1).replace(" ", "T"))
        except ValueError:
            return None
    m = SYSLOG_TS.match(line)
    if m:
        mon, day, hh, mm, ss = m.groups()
        try:
            return datetime(datetime.now().year, MONTHS[mon],
                            int(day), int(hh), int(mm), int(ss))
        except (ValueError, KeyError):
            return None
    return None


def run(args):
    events = []
    for path in args.paths:
        try:
            with open(path, errors="replace") as fh:
                for line in fh:
                    ts = line_ts(line)
                    if ts:
                        events.append((ts, path, line.rstrip()))
        except OSError as e:
            print(f"warn: {path}: {e}")
    lo = datetime.fromisoformat(args.since) if args.since else None
    hi = datetime.fromisoformat(args.until) if args.until else None
    events = [(t, p, l) for t, p, l in events
              if (lo is None or t >= lo) and (hi is None or t <= hi)]
    events.sort()
    if args.json:
        print(json.dumps(
            [{"ts": t.isoformat(), "source": p, "line": l}
             for t, p, l in events], indent=2))
    else:
        for t, p, l in events:
            print(f"{t.isoformat()} {p.split('/')[-1]:>16s} {l[:120]}")
    return 0
