"""0.45.1 small fixes: the version message, the `lab pair` command, no +5 for a DLL without an entry point,
newer Office files, and two pointers to README sections that are gone. Synthetic bytes only."""
import io
import struct
import zipfile
from pathlib import Path

import pytest

from fatbox.fetch.common import run_fetch
from fatbox.fetch.meta import TYPE_GROUPS, Filters
from fatbox.host import cli as hostcli
from fatbox.host import lab as labmod
from fatbox.host.controller import off_main_note
from fatbox.host.settings import HostSettings
from fatbox.static.basics import local_file_type
from fatbox.static.triage import triage
from fatbox.store import Store, make_sample_zip, sha256_bytes
from test_compile_time import PAST, build_pe

ROOT = Path(__file__).resolve().parent.parent
EP_REASON = "entrypoint outside .text"


# ---- H: the version message ---------------------------------------------------------------------------
def test_branch_note_mentions_two_pcs_only_in_a_two_machine_lab():
    one = off_main_note("someone/x")
    assert "git branch 'someone/x'" in one and one.endswith("the same code.") and "two PCs" not in one
    assert "(two PCs: only what is on GitHub)." in off_main_note("someone/x", remote=True)
    assert off_main_note("main", remote=True) == "" and off_main_note(None) == ""


def test_version_message_says_this_pc():
    src = (ROOT / "fatbox" / "host" / "controller.py").read_text(encoding="utf-8")
    assert "this PC {host}. Fetch is off until they match: click Update VM." in src
    assert "than this PC ({host})" in src and "the host {host}" not in src


# ---- I: `lab pair` prints this PC's VM and user ---------------------------------------------------------
def test_lab_pair_prints_the_vm_and_user(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(labmod, "make_key", lambda s: (True, "ssh-ed25519 AAAAtest fatbox-lab"))
    s = HostSettings(vm="my-lab-vm", guest_user="sam", guest_python=r"C:\Py\python.exe", home=tmp_path)
    assert hostcli.lab_cmd("pair", s) == 0
    out = capsys.readouterr().out
    line = next(ln for ln in out.splitlines() if "lab-setup.ps1" in ln)
    assert '-PublicKey "ssh-ed25519 AAAAtest fatbox-lab"' in line
    assert '-Vm "my-lab-vm" -GuestUser "sam" -GuestPython "C:\\Py\\python.exe"' in line


# ---- J: a resource-only DLL gets no +5 ------------------------------------------------------------------
def _pe(dll: bool, ep: int) -> bytes:
    b = bytearray(build_pe(PAST))
    b[0x56:0x58] = struct.pack("<H", 0x2102 if dll else 0x0102)     # file header Characteristics
    b[0x68:0x6C] = struct.pack("<I", ep)                            # optional header AddressOfEntryPoint
    return bytes(b)


def test_dll_without_entry_point_gets_no_points():
    assert not any(EP_REASON in r for r in triage(_pe(dll=True, ep=0), "res.dll")["reasons"])


def test_entry_point_outside_text_still_scores():
    assert any(EP_REASON in r for r in triage(_pe(dll=True, ep=0x5000), "odd.dll")["reasons"])
    assert any(EP_REASON in r for r in triage(_pe(dll=False, ep=0), "zero.exe")["reasons"])  # an EXE: still odd


# ---- K: docx, xlsx, pptx and the macro kinds ------------------------------------------------------------
def office_zip(folder: str, macro: bool = False, extra: bytes = b"") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr(f"{folder}document.xml", "<doc/>" + extra.hex())
        if macro:
            zf.writestr(f"{folder}vbaProject.bin", b"\x00" * 16)
    return buf.getvalue()


@pytest.mark.parametrize("folder,plain,macro", [("word/", "docx", "docm"), ("xl/", "xlsx", "xlsm"),
                                                ("ppt/", "pptx", "pptm")])
def test_office_zips_are_recognised(folder, plain, macro):
    assert local_file_type(office_zip(folder)) == plain
    assert local_file_type(office_zip(folder, macro=True)) == macro
    assert plain in TYPE_GROUPS["office"] and macro in TYPE_GROUPS["office"]


def test_other_zips_stay_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("word/readme.txt", "no content types file")
    assert local_file_type(buf.getvalue()) == "zip"
    assert local_file_type(b"PK\x03\x04" + b"\x00" * 30) == "zip"    # broken: still just "zip", no error


def test_office_filter_keeps_a_docx(tmp_path):
    doc = office_zip("word/", extra=b"unique-1")
    sha = sha256_bytes(doc)

    class Src:
        name = "fake"

        def list_candidates(self):
            return [{"sha256": sha, "file_type": "docx"}]

        def download_zip(self, s, pw, max_bytes, deadline_s=300, progress=None):
            return make_sample_zip("x", doc, pw)
    f = Filters(file_types=TYPE_GROUPS["office"], delay_seconds=0)
    assert run_fetch(Store(tmp_path), Src(), f, "infected", 1 << 20) == [sha]


# ---- L: no pointers to README sections that are gone ----------------------------------------------------
def test_no_pointers_to_removed_readme_sections():
    for rel in ("scripts/lab/provision-vm.ps1", "fatbox/updater.py"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "Create a read-only token" not in text and "bootstrap from the README" not in text, rel
