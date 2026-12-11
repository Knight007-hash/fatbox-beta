"""0.45.1: one IOC can't blow up a report, and UTF-16 strings aren't lost behind many ASCII ones. Synthetic bytes."""
from fatbox.static.strings_iocs import IOC_MAX_CHARS, extract_iocs, extract_strings


def test_huge_url_is_cut():
    url = "http://evil.example.com/" + "a" * 1_000_000
    iocs = extract_iocs(["x " + url])
    assert len(iocs["urls"]) == 1
    got = iocs["urls"][0]
    assert len(got) == IOC_MAX_CHARS and got.endswith("…") and got.startswith("http://evil.example.com/")


def test_cut_duplicates_count_once():
    base = "http://evil.example.com/" + "b" * 400
    iocs = extract_iocs([base + "1", base + "2"])
    assert len(iocs["urls"]) == 1


def test_long_paths_and_registry_are_cut():
    iocs = extract_iocs(["C:\\Users\\" + "p" * 5000, "HKLM\\Software\\" + "r" * 5000])
    assert all(len(s) <= IOC_MAX_CHARS for s in iocs["paths"] + iocs["registry"])
    assert iocs["paths"] and iocs["registry"]


def test_short_iocs_unchanged():
    iocs = extract_iocs(["see http://evil.example.com/gate.php now"])
    assert iocs["urls"] == ["http://evil.example.com/gate.php"]


def test_utf16_found_after_many_ascii_strings():
    ascii_part = b"\x00".join(b"str%06d" % i for i in range(25_000))
    wide = "http://wide.example.net/payload".encode("utf-16le")
    strings = extract_strings(ascii_part + b"\x00\x00" + wide)
    assert "http://wide.example.net/payload" in strings
    assert sum(s.startswith("str") for s in strings) == 20_000  # the ASCII cap still holds
    assert extract_iocs(strings)["urls"] == ["http://wide.example.net/payload"]
