"""0.45.0: the VM settings check (INV-6, INV-7): what it reads, what it blocks, and the Fix settings button."""
import json
import os

import pytest

from fatbox.host import vmguard
from fatbox.host.vbox import GuestError
from fatbox.host.vmctl import VmControl
from test_host import guest_log, lab, vmctl  # noqa: F401  (fixtures)

SAFE = {"VMState": "running", "nic1": "nat", **{f"nic{n}": "none" for n in range(2, 9)}, "clipboard": "disabled",
        "clipboard_file_transfers": "off", "draganddrop": "disabled", "vrde": "off", "usb": "off", "accelerate3d": "off"}


def levels(kv):
    return [(p.level, p.key) for p in vmguard.check(kv)]


# ---- the rules -----------------------------------------------------------------------------------------------
def test_a_set_up_vm_has_no_problems():
    assert vmguard.check(SAFE) == []


@pytest.mark.parametrize("key, value", [
    ("clipboard", "bidirectional"), ("clipboard", "hosttoguest"), ("clipboard_file_transfers", "on"),
    ("draganddrop", "guesttohost"), ("nic1", "bridged"), ("nic2", "nat"), ("nic8", "intnet"),
    ("SharedFolderNameMachineMapping1", "Downloads"), ("SharedFolderNameTransientMapping1", "tmp")])
def test_every_open_door_blocks(key, value):
    assert levels({**SAFE, key: value}) == [("block", key)]


@pytest.mark.parametrize("key, value", [("usb", "on"), ("xhci", "on"), ("vrde", "on"), ("accelerate3d", "on"),
                                        ("Forwarding(0)", "rdp,tcp,,3389,,3389")])
def test_user_choices_only_warn(key, value):
    assert [lv for lv, _ in levels({**SAFE, key: value})] == ["warn"]


def test_unreadable_settings_block_but_missing_cards_are_fine():
    kv = {k: v for k, v in SAFE.items() if not k.startswith(("nic", "clipboard_file"))}
    assert [k for _, k in levels(kv)] == ["nic1"]          # cards 2-8 and file transfers may simply not be listed
    assert [k for _, k in levels({"VMState": "running"})] == ["clipboard", "draganddrop", "nic1"]  # never "safe"


def test_values_are_shown_as_plain_short_text():
    p = vmguard.check({**SAFE, "SharedFolderNameMachineMapping1": "x\x1b[2J‮" + "y" * 200})[0]
    assert "\x1b" not in p.text and "‮" not in p.text and len(p.text) < 100


def test_fix_closes_only_what_blocks_in_one_modifyvm():
    probs = vmguard.check({**SAFE, "clipboard": "bidirectional", "nic3": "nat", "usb": "on",
                           "SharedFolderNameMachineMapping1": "a folder"})
    assert vmguard.fix_args("my vm", probs) == [
        ("modifyvm", "my vm", "--clipboard-mode", "disabled", "--nic3", "none"),
        ("sharedfolder", "remove", "my vm", "--name", "a folder")]          # USB stays: a warning is the user's call
    assert vmguard.command_line("my vm", probs) == ('VBoxManage modifyvm "my vm" --clipboard-mode disabled --nic3 none\n'
                                                    'VBoxManage sharedfolder remove "my vm" --name "a folder"')


def test_a_folder_named_like_a_placeholder_stays_a_name():
    probs = vmguard.check({**SAFE, "SharedFolderNameMachineMapping1": "{vm}"})
    assert vmguard.fix_args("lab", probs) == [("sharedfolder", "remove", "lab", "--name", "{vm}")]


def test_the_guest_cannot_hide_an_open_door():
    """VirtualBox prints its own lines first; whatever the guest reports comes later and loses (first wins)."""
    kv = VmControl._kv('clipboard="bidirectional"\nnic1="nat"\ndraganddrop="disabled"\n'
                       'clipboard="disabled"\n/VirtualBox/GuestInfo/Net/0/Status="Up"')
    assert levels(kv) == [("block", "clipboard")]


# ---- with the fake VirtualBox --------------------------------------------------------------------------------
def set_vm(**kw):
    f = os.environ["FAKE_VM_FILE"]
    vm = json.load(open(f))
    vm.update(kw)
    json.dump(vm, open(f, "w"))


def test_info_reports_the_settings(vmctl):
    vm, _ = vmctl
    assert vm.info()["guard"] == []
    set_vm(settings={"clipboard": "bidirectional", "usb": "on"})
    info = vm.info()
    assert info["guard"] == [{"level": "block", "text": "clipboard is on (bidirectional)"},
                             {"level": "warn", "text": "USB is on: a USB device could be plugged into the VM"}]
    assert info["guard_fix"] == "VBoxManage modifyvm fatbox-vm --clipboard-mode disabled"


@pytest.mark.parametrize("job", ["fetch", "browse", "triage", "update_vm"])
def test_every_job_refuses_with_an_open_door(lab, job):
    ctl, _, _ = lab
    set_vm(settings={"draganddrop": "bidirectional"})
    run = {"fetch": lambda: ctl.fetch({"mode": "recent", "max": 1}, print),
           "browse": lambda: ctl.browse({"mode": "recent"}, print),
           "triage": lambda: ctl.triage(print),
           "update_vm": lambda: ctl.update_vm(print)}[job]
    with pytest.raises(GuestError, match=r"^VM settings not safe: drag-and-drop is on \(bidirectional\)\. Nothing was started"):
        run()
    assert guest_log() == [] and ctl.vm.cable() == "off"          # nothing ran in the VM, the network never went on


def test_the_version_shortcut_never_skips_the_check(lab):
    ctl, _, _ = lab
    ctl._ready()                         # passes and remembers this boot's version check
    set_vm(settings={"clipboard": "hosttoguest"})
    with pytest.raises(GuestError, match="clipboard is on"):
        ctl._ready()


def test_a_warning_only_logs(lab):
    ctl, _, _ = lab
    set_vm(settings={"usb": "on"})
    lines = []
    ctl._ready(say=lines.append)
    assert "--- warning: USB is on: a USB device could be plugged into the VM" in lines


def test_no_clean_snapshot_when_a_door_opened_meanwhile(lab, monkeypatch):
    """Settings can change while the VM runs: checked again right before the photo, nothing taken or marked."""
    ctl, _, _ = lab
    ctl.settle_s = 0
    real = ctl._shut_down

    def shut_down_and_open(say):
        real(say)
        set_vm(settings={"SharedFolderNameMachineMapping1": "C_DRIVE"})
    monkeypatch.setattr(ctl, "_shut_down", shut_down_and_open)
    with pytest.raises(GuestError, match="shared folder 'C_DRIVE' is set. No snapshot taken"):
        ctl.make_clean_snapshot(print)
    assert ctl.vm.snapshots()[0] == [] and ctl.snapshot_view()["default"] is None


def test_manual_connect_is_refused(lab, vmctl):
    from fatbox.host.server import Job, vm_action
    ctl, _, _ = lab
    vm, _ = vmctl
    vm.set_network(False)
    set_vm(settings={"nic2": "bridged"})
    with pytest.raises(GuestError, match="network card 2 is on .* The network stayed off"):
        vm_action(vm, Job(ctl), "network", {"on": True, "confirm": True})
    assert vm.cable() == "off"
    vm_action(vm, Job(ctl), "network", {"on": False})   # disconnecting is always allowed


def test_fix_settings_button(lab, vmctl):
    from fatbox.host.server import Job, vm_action
    ctl, _, _ = lab
    vm, _ = vmctl
    job = Job(ctl)
    set_vm(settings={"clipboard": "bidirectional", "clipboard_file_transfers": "on", "draganddrop": "hosttoguest",
                     "nic1": "bridged", "nic4": "nat", "SharedFolderNameMachineMapping1": "Downloads", "usb": "on"})
    with pytest.raises(ValueError, match="can't fix-settings while the VM is 'running'"):
        vm_action(vm, job, "fix-settings", {})
    vm.poweroff()
    vm_action(vm, job, "fix-settings", {})
    assert [p["level"] for p in vm.info()["guard"]] == ["warn"]          # USB was left alone
    assert any("VM settings fixed" in t for _, t in job.lines)
    log = open(os.environ["FAKE_VM_FILE"] + ".log").read()
    assert "sharedfolder remove fatbox-vm --name Downloads" in log


def test_fix_settings_never_in_a_two_machine_lab(lab, vmctl):
    from fatbox.host.server import Job, vm_action
    from fatbox.host.settings import LabSettings
    ctl, _, _ = lab
    vm, _ = vmctl
    vm.poweroff()
    set_vm(settings={"clipboard": "bidirectional"})
    ctl.s.lab = LabSettings("two-pcs", "10.0.0.9", "lab", 22)
    with pytest.raises(ValueError, match="run the command shown in the red bar on the test PC"):
        vm_action(vm, Job(ctl), "fix-settings", {})
