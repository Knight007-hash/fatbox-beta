"""0.45.0 (INV-2): a sample reaches the vault only as a password zip FatBox made itself, whatever it arrived in."""
import io
import types
import zipfile

import pytest

from fatbox.cli import cmd_import
from fatbox.fetch.common import fetch_one
from fatbox.store import Store, make_sample_zip, read_sample_from_zip, sha256_bytes, zip_is_locked

BODY = b"MZ" + b"\x00" * 200 + b"synthetic test bytes, not a program"


def plain_zip(name: str, data: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(name, data)
    return buf.getvalue()


def test_zip_is_locked():
    assert zip_is_locked(make_sample_zip("a", BODY, "infected"))
    assert not zip_is_locked(plain_zip("a", BODY))
    assert not zip_is_locked(b"PK\x03\x04 not really a zip") and not zip_is_locked(b"")
    empty = io.BytesIO()
    zipfile.ZipFile(empty, "w").close()
    assert not zip_is_locked(empty.getvalue())                     # no member: nothing to call locked


def test_vault_refuses_an_unlocked_zip(tmp_path):
    store = Store(tmp_path)
    sha = sha256_bytes(BODY)
    with pytest.raises(ValueError, match="not password-protected"):
        store.add(sha, plain_zip("a", BODY), {}, "manual")
    assert not store.has(sha) and not store.zip_path_for(sha).exists()


class OpenSource:
    """A sample source whose zip has no password (a broken or hostile mirror)."""
    name = "fake"

    def download_zip(self, sha, pw, max_bytes, deadline_s=300, progress=None):
        return plain_zip("sample.exe", BODY)


def test_fetch_repacks_an_unlocked_download(tmp_path):
    store = Store(tmp_path)
    sha = sha256_bytes(BODY)
    status, _, _ = fetch_one(store, OpenSource(), {"sha256": sha}, "infected", 1 << 20, [], 60)
    assert status == "stored"
    stored = store.zip_path_for(sha).read_bytes()
    assert zip_is_locked(stored) and BODY not in stored
    assert read_sample_from_zip(stored, "infected", 1 << 20) == ("sample.exe", BODY)


def test_import_repacks_an_unlocked_zip(tmp_path):
    store = Store(tmp_path / "data")
    src = tmp_path / "in.zip"
    src.write_bytes(plain_zip("sample.exe", BODY))
    cfg = types.SimpleNamespace(zip_password="infected")
    args = types.SimpleNamespace(path=str(src), password=None, tag=[])
    assert cmd_import(cfg, store, args) == 0
    stored = store.zip_path_for(sha256_bytes(BODY)).read_bytes()
    assert zip_is_locked(stored) and read_sample_from_zip(stored, "infected", 1 << 20)[1] == BODY
