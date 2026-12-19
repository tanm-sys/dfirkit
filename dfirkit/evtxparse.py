"""Windows evtx triage. Uses python-evtx when available; degrades to a clear
error otherwise. Designed for quick triage, not deep carving."""

import json
import sys
import xml.etree.ElementTree as ET

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def _text(el, path):
    node = el.find(path)
    return node.text if node is not None else None


def _data_map(el):
    out = {}
    for d in el.iter(f"{NS}Data") + el.iter(f"{NS}EventData"):
        name = d.get("Name")
        if name:
            out[name] = d.text
    return out


def parse(path):
    try:
        from Evtx.Evtx import Evtx
    except ImportError:
        print("evtx support needs python-evtx: pip install evtx", file=sys.stderr)
        sys.exit(3)
    with Evtx(path) as log:
        for record in log.records():
            try:
                root = ET.fromstring(record.xml())
            except ET.ParseError:
                continue
            sys_el = root.find(f"{NS}System")
            if sys_el is None:
                continue
            eid = _text(sys_el, f"{NS}EventID")
            ts_el = sys_el.find(f"{NS}TimeCreated")
            yield {
                "record": record.record_num(),
                "event_id": int(eid) if eid and eid.isdigit() else eid,
                "timestamp": ts_el.get("SystemTime") if ts_el is not None else None,
                "computer": _text(sys_el, f"{NS}Computer"),
                "data": _data_map(root),
            }


# high-signal event ids for triage
NOTABLE = {
    4624: "logon", 4625: "failed logon", 4634: "logoff",
    4688: "process created", 4697: "service installed",
    4698: "scheduled task created", 4702: "task updated",
    4720: "user created", 4726: "user deleted",
    4732: "added to local group", 4740: "account locked",
    1102: "log cleared", 7045: "service installed (system)",
}


def run(args):
    wanted = set(args.event_id or [])
    shown = 0
    counts = {}
    for rec in parse(args.path):
        eid = rec["event_id"]
        counts[eid] = counts.get(eid, 0) + 1
        if wanted and eid not in wanted:
            continue
        if shown >= args.limit:
            continue
        shown += 1
        if args.json:
            print(json.dumps(rec))
        else:
            tag = NOTABLE.get(eid, "")
            data = "; ".join(f"{k}={v}" for k, v in
                             list(rec["data"].items())[:6] if v)
            print(f"[{rec['timestamp']}] EID {eid} {tag} {data}".rstrip())
    if not args.json:
        print("--- event id histogram ---")
        for eid, c in sorted(counts.items(), key=lambda x: -x[1])[:15]:
            print(f"  {eid}: {c} {NOTABLE.get(eid, '')}")
    return 0
