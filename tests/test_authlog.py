import io
import json
import os
import sys
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from dfirkit import authlog

SAMPLE = """Jan 10 03:14:01 srv sshd[100]: Failed password for invalid user admin from 10.0.0.9 port 50001 ssh2
Jan 10 03:14:03 srv sshd[100]: Failed password for invalid user root from 10.0.0.9 port 50002 ssh2
Jan 10 03:14:05 srv sshd[100]: Failed password for invalid user test from 10.0.0.9 port 50003 ssh2
Jan 10 03:14:07 srv sshd[100]: Failed password for invalid user oracle from 10.0.0.9 port 50004 ssh2
Jan 10 03:14:09 srv sshd[100]: Failed password for invalid user guest from 10.0.0.9 port 50005 ssh2
Jan 10 03:15:01 srv sshd[100]: Accepted password for alice from 10.0.0.20 port 51000 ssh2
Jan 10 03:20:00 srv sudo[200]: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/cat /etc/shadow
Jan 10 04:00:00 srv useradd[300]: new user: name=backdoor, UID=1001, GID=1001
"""


def _write(tmp_path, body):
    p = tmp_path / "auth.log"
    p.write_text(body)
    return str(p)


def test_counts(tmp_path):
    rep = authlog.analyze([_write(tmp_path, SAMPLE)], window=120, threshold=3)
    assert rep["total_failed"] == 5
    assert rep["total_accepted"] == 1
    assert len(rep["users_created"]) == 1
    assert rep["users_created"][0]["user"] == "backdoor"
    assert rep["sudo_commands"] == 1


def test_burst(tmp_path):
    rep = authlog.analyze([_write(tmp_path, SAMPLE)], window=120, threshold=5)
    assert len(rep["bursts"]) == 1
    assert rep["bursts"][0]["src"] == "10.0.0.9"
    assert rep["bursts"][0]["attempts"] == 5


def test_below_threshold(tmp_path):
    rep = authlog.analyze([_write(tmp_path, SAMPLE)], window=120, threshold=10)
    assert rep["bursts"] == []


def test_spray(tmp_path):
    rep = authlog.analyze([_write(tmp_path, SAMPLE)], window=120, threshold=5)
    assert len(rep["spray"]) == 1
    assert rep["spray"][0]["distinct_users"] == 5


def test_sparse_log(tmp_path):
    p = _write(tmp_path, "Jan 10 00:00:00 x cron[1]: (root) CMD (run-parts /etc/cron.hourly)\n")
    rep = authlog.analyze([p])
    assert rep["total_failed"] == 0 and rep["bursts"] == []
