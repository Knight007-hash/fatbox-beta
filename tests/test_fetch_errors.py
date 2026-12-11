"""0.45.1: one broken download fails only that sample, and Browse with no network says so in one line.
Synthetic bytes only."""
import json

import pytest
import requests

from fatbox import cli
from fatbox.fetch.common import FetchStats, run_fetch
from fatbox.store import Store, make_sample_zip, sha256_bytes
from test_pipeline import FILTERS, _pe


class BrokenSecond:
    """Three samples; the second arrives as a broken zip of the given kind."""
    name = "fake"

    def __init__(self, samples, broken):
        self.samples, self.broken = samples, broken

    def list_candidates(self):
        return [{"sha256": s, "file_type": "exe"} for s in self.samples]

    def download_zip(self, sha, pw, max_bytes, deadline_s=300, progress=None):
        z = make_sample_zip("x", self.samples[sha], pw)
        if sha != list(self.samples)[1]:
            return z
        if self.broken == "garbage":
            return b"PK\x03\x04" + b"\x00" * 40              # not a zip at all
        if self.broken == "cut":
            return z[:len(z) // 2]                           # download cut off half way
        bad = bytearray(z)                                    # damaged compressed data in the middle
        for i in range(60, min(len(bad) - 40, 200)):
            bad[i] ^= 0xFF
        return bytes(bad)


@pytest.mark.parametrize("broken", ["garbage", "cut", "flipped"])
def test_broken_zip_fails_one_sample_only(tmp_path, broken):
    data = [_pe() for _ in range(3)]
    samples = {sha256_bytes(d): d for d in data}
    stats = FetchStats()
    added = run_fetch(Store(tmp_path), BrokenSecond(samples, broken), FILTERS, "infected", 1 << 20, stats=stats)
    first, _, third = list(samples)
    assert added == [first, third]
    assert stats.stored == 2 and stats.failed == 1


def test_browse_without_network_is_one_plain_line(tmp_path, monkeypatch, capsys):
    cfg = tmp_path / "config.toml"
    cfg.write_text('[paths]\ndata_dir = "./data"\n')

    class Down:
        def list_candidates(self):
            raise requests.ConnectionError("HTTPSConnectionPool(host='mb-api.abuse.ch'): Max retries exceeded")
    monkeypatch.setattr(cli, "make_source", lambda c, n, a: Down())
    assert cli.main(["-c", str(cfg), "browse", "--mode", "recent"]) == 2
    out = capsys.readouterr()
    assert out.out == "" and "Traceback" not in out.err
    assert out.err.strip() == ("browse failed: could not reach MalwareBazaar (ConnectionError). Check the internet "
                               "connection, then click Browse again.")
    json.dumps(out.err)  # one line of plain text
