"""Read-only linux persistence-artifact scanner.

Checks the usual places an attacker plants persistence: cron, systemd units,
shell rc files, ssh keys, preload hijacks, setuid binaries, tmp jobs.
Everything is read-only; severity ratings are heuristic, not verdicts.
"""

import json
import os
import re
import stat

FINDINGS = []

INTERESTING_CRON = re.compile(
    r"(curl|wget|bash|sh|python|perl|nc|ncat|base64|/dev/tcp|/tmp/|\.\w+/)")


def _record(sev, kind, path, detail):
    FINDINGS.append({"severity": sev, "type": kind, "path": path, "detail": detail})


def _read(path, limit=65536):
    try:
        with open(path, errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return ""


def check_cron(root):
    spots = [
        "etc/crontab", "etc/cron.d", "etc/cron.daily", "etc/cron.hourly",
        "etc/cron.weekly", "etc/cron.monthly", "var/spool/cron",
        "var/spool/cron/crontabs", "etc/anacrontab",
    ]
    for spot in spots:
        p = os.path.join(root, spot)
        if os.path.isfile(p):
            _scan_cron_file(p)
        elif os.path.isdir(p):
            for dirpath, _, files in os.walk(p):
                for f in files:
                    _scan_cron_file(os.path.join(dirpath, f))


def _scan_cron_file(path):
    body = _read(path)
    for i, line in enumerate(body.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if INTERESTING_CRON.search(line):
            _record("high", "cron", path, f"line {i}: {line[:160]}")
        else:
            _record("info", "cron", path, f"line {i}: {line[:160]}")


def check_systemd(root):
    units = [
        "etc/systemd/system", "usr/lib/systemd/system",
        "lib/systemd/system", "run/systemd/system",
    ]
    for u in units:
        base = os.path.join(root, u)
        if not os.path.isdir(base):
            continue
        for dirpath, _, files in os.walk(base):
            for f in files:
                if not f.endswith((".service", ".timer", ".socket")):
                    continue
                p = os.path.join(dirpath, f)
                body = _read(p)
                for directive in ("ExecStart", "ExecStartPre", "ExecStartPost"):
                    m = re.search(rf"^{directive}\s*=\s*(.+)$", body, re.M)
                    if m and INTERESTING_CRON.search(m.group(1)):
                        _record("high", "systemd", p,
                                f"{directive}={m.group(1).strip()[:160]}")
                if re.search(r"^WantedBy=default\.target", body, re.M):
                    _record("medium", "systemd", p, "wanted by default.target")


def check_shell_rc(root):
    homes = ["root"]
    for d in ("home",):
        hd = os.path.join(root, d)
        if os.path.isdir(hd):
            homes += [os.path.join(d, u) for u in os.listdir(hd)]
    rcfiles = [".bashrc", ".bash_profile", ".profile", ".zshrc"]
    for home in homes:
        for rc in rcfiles:
            p = os.path.join(root, home, rc)
            body = _read(p)
            for i, line in enumerate(body.splitlines(), 1):
                if INTERESTING_CRON.search(line):
                    _record("medium", "shellrc", p, f"line {i}: {line[:160]}")


def check_ssh_keys(root):
    for base in ("root", "home"):
        bd = os.path.join(root, base)
        if not os.path.isdir(bd):
            continue
        targets = [bd] if base == "root" else [
            os.path.join(bd, u) for u in os.listdir(bd)]
        for t in targets:
            ak = os.path.join(t, ".ssh", "authorized_keys")
            body = _read(ak)
            if body:
                n = len([l for l in body.splitlines() if l.strip() and not l.startswith("#")])
                _record("info", "ssh", ak, f"{n} authorized key(s)")


def check_preload(root):
    for p in ("etc/ld.so.preload",):
        fp = os.path.join(root, p)
        if os.path.exists(fp):
            _record("critical", "ld_preload", fp, _read(fp)[:200].strip())


def check_suid(root):
    known = {
        "passwd", "su", "sudo", "mount", "umount", "ping", "chsh", "chfn",
        "newgrp", "gpasswd", "fusermount", "fusermount3", "pkexec",
        "unix_chkpwd", "expiry", "chage", "ssh-keysign", "dbus-daemon-launch-helper",
        "Xorg.wrap", "snap-confine",
    }
    for dirpath, dirs, files in os.walk(root):
        # skip virtual filesystems when scanning /
        dirs[:] = [d for d in dirs if os.path.join(dirpath, d) not in
                   ("/proc", "/sys", "/dev", "/run")]
        for f in files:
            p = os.path.join(dirpath, f)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if st.st_mode & stat.S_ISUID and stat.S_ISREG(st.st_mode):
                if f not in known:
                    _record("medium", "suid", p, "non-standard suid binary")


def check_tmp_exec(root):
    for d in ("tmp", "var/tmp", "dev/shm"):
        td = os.path.join(root, d)
        if not os.path.isdir(td):
            continue
        for dirpath, _, files in os.walk(td):
            for f in files:
                p = os.path.join(dirpath, f)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_mode & 0o111:
                    _record("medium", "tmp_exec", p, "executable in world-writable dir")


def scan(root):
    global FINDINGS
    FINDINGS = []
    check_cron(root)
    check_systemd(root)
    check_shell_rc(root)
    check_ssh_keys(root)
    check_preload(root)
    check_suid(root)
    check_tmp_exec(root)
    return FINDINGS


def run(args):
    findings = scan(args.root)
    if args.json:
        print(json.dumps(findings, indent=2))
        return 0
    order = {"critical": 0, "high": 1, "medium": 2, "info": 3}
    findings.sort(key=lambda f: order[f["severity"]])
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    print(f"persistence scan of {args.root}: "
          + ", ".join(f"{k}={v}" for k, v in sorted(counts.items(), key=lambda x: order[x[0]])))
    for f in findings:
        if f["severity"] == "info":
            continue
        print(f"  [{f['severity'].upper():8s}] {f['type']:10s} {f['path']}")
        print(f"             {f['detail']}")
    return 0
