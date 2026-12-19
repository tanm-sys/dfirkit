"""dfirkit - forensic triage utilities for DFIR work."""

import argparse
import sys


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="dfirkit",
        description="forensic triage utilities: authlog analysis, persistence scan, evtx triage, timeline merging",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_auth = sub.add_parser("authlog", help="analyze linux auth.log files")
    p_auth.add_argument("paths", nargs="+", help="auth.log file(s)")
    p_auth.add_argument("--window", type=int, default=120, help="bruteforce burst window in seconds (default 120)")
    p_auth.add_argument("--threshold", type=int, default=10, help="failed attempts per window to flag (default 10)")
    p_auth.add_argument("--json", action="store_true", help="emit json")

    p_persist = sub.add_parser("persist", help="scan a linux filesystem for persistence artifacts")
    p_persist.add_argument("root", nargs="?", default="/", help="filesystem root to scan (default /)")
    p_persist.add_argument("--json", action="store_true", help="emit json")

    p_evtx = sub.add_parser("evtx", help="triage windows evtx files")
    p_evtx.add_argument("path", help="evtx file")
    p_evtx.add_argument("--event-id", type=int, action="append", help="only include these event ids")
    p_evtx.add_argument("--limit", type=int, default=50, help="max records printed (default 50)")
    p_evtx.add_argument("--json", action="store_true", help="emit json")

    p_tl = sub.add_parser("timeline", help="merge log sources into one sorted timeline")
    p_tl.add_argument("paths", nargs="+", help="log files (auth.log, syslog, ...)")
    p_tl.add_argument("--since", help="iso8601 lower bound")
    p_tl.add_argument("--until", help="iso8601 upper bound")
    p_tl.add_argument("--json", action="store_true", help="emit json")

    args = parser.parse_args(argv)

    if args.command == "authlog":
        from dfirkit import authlog
        return authlog.run(args)
    if args.command == "persist":
        from dfirkit import persist
        return persist.run(args)
    if args.command == "evtx":
        from dfirkit import evtxparse
        return evtxparse.run(args)
    if args.command == "timeline":
        from dfirkit import timeline
        return timeline.run(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
