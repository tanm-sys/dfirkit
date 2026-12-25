import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from dfirkit import timeline


def test_line_ts_iso():
    ts = timeline.line_ts("2026-12-19T04:11:32 host service: something")
    assert ts is not None and (ts.year, ts.month, ts.day) == (2026, 12, 19)


def test_line_ts_iso_space_variant():
    ts = timeline.line_ts("2026-12-19 04:11:32 host service: something")
    assert ts is not None and ts.hour == 4


def test_line_ts_syslog():
    ts = timeline.line_ts("Dec 19 04:11:32 host sshd[1]: x")
    assert ts is not None and (ts.month, ts.day, ts.hour) == (12, 19, 4)


def test_line_ts_garbage():
    assert timeline.line_ts("no timestamp here") is None
    assert timeline.line_ts("") is None


def _args(paths, since=None, until=None, json=False):
    return argparse.Namespace(paths=paths, since=since, until=until, json=json)


def test_run_merges_sorted(tmp_path, capsys):
    f1 = tmp_path / "a.log"
    f2 = tmp_path / "b.log"
    f1.write_text("Dec 19 04:12:00 h x: second\nDec 19 04:10:00 h x: first\n")
    f2.write_text("2026-12-19T04:11:00 h x: middle\n")
    timeline.run(_args([str(f1), str(f2)]))
    out = capsys.readouterr().out
    assert out.index("first") < out.index("middle") < out.index("second")


def test_run_since_filter(tmp_path, capsys):
    f1 = tmp_path / "a.log"
    f1.write_text("2026-12-18T04:11:00 h x: old\n2026-12-19T04:11:00 h x: new\n")
    timeline.run(_args([str(f1)], since="2026-12-19T00:00:00"))
    out = capsys.readouterr().out
    assert "new" in out and "old" not in out


def test_run_missing_file_warns(tmp_path, capsys):
    timeline.run(_args([str(tmp_path / "nope.log")]))
    assert "warn" in capsys.readouterr().out
