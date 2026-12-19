# dfirkit

forensic triage utilities i keep reaching for during investigations.
pure python, read-only, no agents — point it at pulled artifacts or a
mounted filesystem and get signal fast.

## install

```bash
pip install dfirkit          # or: pip install git+https://github.com/tanm-sys/dfirkit
pip install dfirkit[evtx]    # adds windows event log support
```

## usage

```bash
# linux auth.log triage — bruteforce bursts, password spray,
# new accounts, sudo abuse
dfirkit authlog auth.log auth.log.1 --threshold 10 --window 120

# read-only persistence sweep of a filesystem root
dfirkit persist /mnt/evidence-root

# windows event log triage with event-id histogram
dfirkit evtx Security.evtx --event-id 4625 --event-id 4698

# merge many log sources into one sorted timeline
dfirkit timeline syslog auth.log kern.log --since 2026-12-01
```

every subcommand takes `--json` for scripting.

## what it looks for

**authlog**
- bruteforce bursts — sliding-window failed-login detection per source ip
- password spray — one source failing across many distinct usernames
- account creation events (`useradd`/`adduser`)
- sudo command frequency per user

**persist** (heuristic, severity-rated)
- cron entries invoking curl/wget/bash/python/nc or referencing tmp paths
- systemd units with scriptable ExecStart chains, default.target units
- shell rc files with downloaders or reverse-shell primitives
- `ld.so.preload`, unexpected setuid binaries, executables in /tmp + /dev/shm
- authorized_keys inventory

**evtx**
- per-record extraction with event-id histogram
- highlights high-signal ids (4624/4625 logons, 4698 task creation,
  1102 log clearing, 7045 service installs, ...)

**timeline**
- syslog + iso8601 timestamp detection, multi-source merge,
  `--since`/`--until` bounds

## why

most ir tooling assumes you already know where to look. this doesn't —
it sweeps the cheap, noisy places first so the interesting stuff floats
up in minutes. severity ratings are heuristics to triage with, not verdicts.

## development

```bash
pip install -e .[dev]
pytest
```
