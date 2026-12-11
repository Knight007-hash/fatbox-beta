"""INV-6 / INV-7 guard: are the VM's sharing and network settings still safe?

Reads only what VirtualBox itself prints for the VM (`showvminfo --machinereadable`, host side, never the
guest). VirtualBox prints its own settings before anything the Guest Additions report and `VmControl._kv` keeps
the first value of each name, so a hacked VM can't hide an open door; at most it could add a false alarm.

check() only compares values. fix_args() turns the problems that block into the VBoxManage calls that close
them; it never touches a warning (USB, 3D, remote display, port forwarding stay the user's choice).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from fatbox.host import validate

BLOCK, WARN = "block", "warn"
NICS = range(2, 9)          # VirtualBox has 8 network cards; FatBox uses only card 1
_SHARED = re.compile(r"^SharedFolderName(?:Machine|Transient)Mapping\d+$")
_FORWARD = re.compile(r"^Forwarding\(\d+\)$")


@dataclass(frozen=True)
class Problem:
    level: str                      # "block" or "warn"
    key: str                        # the showvminfo name, for tests and logs
    text: str                       # plain words for people
    fix: tuple[tuple[str, ...], ...] = field(default=())   # VBoxManage calls after the VM name, block only


def _v(value: str) -> str:
    """A VirtualBox value as shown to people: printable, short."""
    return validate.printable(value)[:60]


def check(kv: dict[str, str]) -> list[Problem]:
    """Every open door, blocks first. A setting that must be off but can't be read blocks too: never assume safe."""
    out: list[Problem] = []

    def must(key: str, ok: set[str], what: str, flag: str, off: str) -> None:
        val = kv.get(key)
        if val is None:
            out.append(Problem(BLOCK, key, f"could not read the {what} setting", (("modifyvm", flag, off),)))
        elif val.lower() not in ok:
            out.append(Problem(BLOCK, key, f"{what} is on ({_v(val)})", (("modifyvm", flag, off),)))

    must("clipboard", {"disabled"}, "clipboard", "--clipboard-mode", "disabled")
    if kv.get("clipboard_file_transfers", "off").lower() not in ("off", "disabled"):
        out.append(Problem(BLOCK, "clipboard_file_transfers", "clipboard file transfers are on",
                           (("modifyvm", "--clipboard-file-transfers", "disabled"),)))
    must("draganddrop", {"disabled"}, "drag-and-drop", "--drag-and-drop", "disabled")
    for k in sorted(k for k in kv if _SHARED.match(k)):
        name = kv[k]
        how = ("sharedfolder", "remove", "{vm}", "--name", name) + (("--transient",) if "Transient" in k else ())
        out.append(Problem(BLOCK, k, f"shared folder '{_v(name)}' is set", (how,)))
    nic1 = kv.get("nic1")
    if nic1 is None:
        out.append(Problem(BLOCK, "nic1", "could not read network card 1", (("modifyvm", "--nic1", "nat"),)))
    elif nic1.lower() != "nat":
        out.append(Problem(BLOCK, "nic1", f"network card 1 is '{_v(nic1)}', not NAT", (("modifyvm", "--nic1", "nat"),)))
    for n in NICS:
        val = kv.get(f"nic{n}", "none")
        if val.lower() != "none":
            out.append(Problem(BLOCK, f"nic{n}", f"network card {n} is on ({_v(val)})",
                               (("modifyvm", f"--nic{n}", "none"),)))

    if any(_FORWARD.match(k) for k in kv):
        out.append(Problem(WARN, "Forwarding", "port forwarding is set: programs on this PC can reach the VM"))
    if kv.get("vrde", "off").lower() not in ("off", "disabled"):
        out.append(Problem(WARN, "vrde", "remote display is on"))
    usb = [k for k in ("usb", "ehci", "xhci") if kv.get(k, "off").lower() not in ("off", "disabled")]
    if usb:
        out.append(Problem(WARN, usb[0], "USB is on: a USB device could be plugged into the VM"))
    if kv.get("accelerate3d", "off").lower() not in ("off", "disabled"):
        out.append(Problem(WARN, "accelerate3d", "3D acceleration is on"))
    return out


def blocks(problems: list[Problem]) -> list[Problem]:
    return [p for p in problems if p.level == BLOCK]


def summary(problems: list[Problem]) -> str:
    """'clipboard is on; drag-and-drop is on' (blocks only)."""
    return "; ".join(p.text for p in blocks(problems))


def fix_args(vm: str, problems: list[Problem]) -> list[tuple[str, ...]]:
    """VBoxManage argument lists that close the blocking problems. One modifyvm call for all its flags."""
    flags: list[str] = []
    other: list[tuple[str, ...]] = []
    for p in blocks(problems):
        for call in p.fix:
            if call[0] == "modifyvm":
                flags += call[1:]
            else:  # ("sharedfolder", "remove", "{vm}", ...): the VM name goes in by position, never by text search
                other.append(call[:2] + (vm,) + call[3:])
    return ([("modifyvm", vm, *flags)] if flags else []) + other


def command_line(vm: str, problems: list[Problem]) -> str:
    """The same fix as text, for a two-machine lab (the gate can't change settings): run it on the test PC."""
    def q(a: str) -> str:
        return f'"{a}"' if re.search(r'[\s"]', a) else a
    return "\n".join("VBoxManage " + " ".join(q(a.replace('"', "")) for a in call) for call in fix_args(vm, problems))
