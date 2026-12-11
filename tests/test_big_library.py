"""0.45.1: big libraries. A full VM list is not "all saved", Save/Discard/Delete take thousands of rows, and a
hostile VM's long names can't blow the library index up (which used to lose rows on the rebuild)."""
import json
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from fatbox.host import controller as ctlmod
from fatbox.host import library as libmod
from fatbox.host import validate
from fatbox.host.library import Library
from fatbox.host.server import POST_MAX_BYTES, Job, make_handler
from fatbox.host.vbox import GuestError
from test_library import VmReports

HIDDEN = "\U000e0041"  # printable() shows it as 10 characters: the worst case a VM can send


def shas(n, start=0):
    return [f"{i:064x}" for i in range(start, start + n)]


def hostile_rows(names):
    """Rows as the host gets them: raw VM JSON through validate.sample_list, every text field at its cap."""
    raw = {"rows": [{"sha256": s, "status": "fetched", "signature": HIDDEN * 300, "file_type": HIDDEN * 300,
                     "file_name": HIDDEN * 300, "error": HIDDEN * 300, "tags": [HIDDEN * 60] * 30} for s in names]}
    return validate.sample_list(json.dumps(raw, ensure_ascii=False).encode())


# ---- the library index stays under its limit ---------------------------------------------------------
def test_row_cap_fits_the_index_limit():
    assert libmod.MAX_ROWS * libmod.ROW_MAX_BYTES < validate.INDEX_MAX_BYTES


def test_hostile_rows_are_cut_and_none_are_lost(tmp_path):
    lib, lines = Library(tmp_path), []
    for k in range(3):                                         # several syncs: the old index grew with each one
        lib.sync(hostile_rows(shas(150)), VmReports(), lines.append)
    size = lib.index_path.stat().st_size
    assert size <= 150 * libmod.ROW_MAX_BYTES + 4096
    rows = lib.rows()
    assert len(rows) == 150 and not any("index" in ln and "rebuilt" in ln for ln in lines)
    r = rows[0]
    assert len(r["tags"]) <= 10 and len(r["signature"]) <= 80 and r["status"] == "fetched" and r["in_vm"]


def test_normal_rows_are_not_cut(tmp_path):
    lib = Library(tmp_path)
    row = {"sha256": "a" * 64, "status": "fetched", "signature": "AgentTesla", "file_type": "exe",
           "file_name": "invoice.exe", "tags": ["exe", "AgentTesla", "stealer"], "error": None}
    lib.sync(validate.sample_list(json.dumps({"rows": [row]}).encode()), VmReports(), lambda _: None)
    got = lib.rows()[0]
    assert got["signature"] == "AgentTesla" and got["tags"] == ["exe", "AgentTesla", "stealer"]


def test_too_big_index_keeps_the_old_file(tmp_path, monkeypatch):
    lib = Library(tmp_path)
    lib.sync(hostile_rows(shas(5)), VmReports(), lambda _: None)
    lib.save(shas(5))
    before = lib.index_path.read_bytes()
    monkeypatch.setattr(validate, "INDEX_MAX_BYTES", len(before) + 100)
    lines = []
    lib.sync(hostile_rows(shas(5) + shas(50, 100)), VmReports(), lines.append)
    assert lib.index_path.read_bytes() == before               # kept, not replaced and not rebuilt
    assert any("kept the old one" in ln for ln in lines)
    assert sorted(r["sha256"] for r in lib.rows()) == shas(5) and all(r["saved"] for r in lib.rows())


# ---- Save/Discard/Delete with thousands of rows ------------------------------------------------------
def test_post_limit_takes_a_full_library():
    body = json.dumps({"sha256": shas(libmod.MAX_ROWS)}).encode()
    assert len(body) < POST_MAX_BYTES


@pytest.fixture
def lab(tmp_path, monkeypatch):
    import test_host
    ctl, sha, home = test_host.lab.__wrapped__(tmp_path, monkeypatch)
    ctl.poll_s = ctl.settle_s = 0
    return ctl, sha, test_host


def test_save_2000_rows_over_http(lab):
    ctl, _, _ = lab
    many = shas(2000)
    ctl.library.sync([{"sha256": s, "status": "fetched", "score": None, "priority": None, "tags": []} for s in many],
                     VmReports(), lambda _: None)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), None)
    port = httpd.server_address[1]
    httpd.RequestHandlerClass = make_handler(ctl, Job(ctl), port, "tok123")
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/library/save",
                                     json.dumps({"sha256": many}).encode(), method="POST",
                                     headers={"Cookie": "fbx=tok123", "X-FatBox": "1"})
        assert len(req.data) > 64 * 1024                       # more than the old limit
        assert json.loads(urllib.request.urlopen(req).read()) == {"saved": 2000}
    finally:
        httpd.shutdown()


# ---- a full VM list is never "everything saved" ------------------------------------------------------
def test_full_list_stops_clean_snapshot(lab, monkeypatch):
    ctl, sha, th = lab
    monkeypatch.setattr(ctlmod, "LIST_LIMIT", 1)               # the one sample in the fake VM fills the list
    with pytest.raises(GuestError, match="1000 or more samples.*nothing was wiped, no snapshot taken"):
        ctl.make_clean_snapshot(lambda _: None)
    assert "wipe-data cable=off" not in th.guest_log() and ctl.vm.snapshots()[0] == []


def test_full_list_makes_revert_ask(lab, monkeypatch):
    ctl, _, _ = lab
    monkeypatch.setattr(ctlmod, "LIST_LIMIT", 1)
    assert "1000 or more samples" in ctl.save_before_revert(lambda _: None)
    monkeypatch.setattr(ctlmod, "LIST_LIMIT", 1000)
    assert ctl.save_before_revert(lambda _: None) is None


def test_full_list_skips_auto_revert(lab, monkeypatch):
    ctl, _, _ = lab
    ctl.make_clean_snapshot(lambda _: None)
    ctl.set_auto_revert(True)
    monkeypatch.setattr(ctlmod, "LIST_LIMIT", 1)
    # the fake VM's list is empty after the wipe: one listed row (with nothing to copy) fills it
    monkeypatch.setattr(ctl, "list_samples", lambda: [{"sha256": "d" * 64, "status": "fetched", "score": None,
                                                       "priority": None, "tags": []}])
    lines = []
    ctl.fetch({"mode": "recent", "max": 1}, lines.append)
    assert "--- auto-revert skipped: not every report was saved. Click Refresh, then Revert" in lines
    assert not any("going back" in ln for ln in lines)
