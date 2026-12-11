# FatBox in the analysis VM

Normally you do nothing here: the FatBox app on your PC fetches, analyses and updates ([HOST.md](HOST.md)).
This page covers setting up a VM by hand and the commands for working inside it.

## Install

**One PC:** follow "Setup (one PC)" in [README.md](README.md). In the VM you only double-click **Setup.cmd**.

**By hand**, in a fresh Windows 10/11 VM with VirtualBox Guest Additions and a local account with a password:

1. With the VM's network on, open **PowerShell as administrator** and paste this one line:

   ```powershell
   irm https://raw.githubusercontent.com/Knight007-hash/fatbox-beta/main/scripts/lab/provision-vm.ps1 -OutFile $env:TEMP\p.ps1; powershell -ExecutionPolicy Bypass -File $env:TEMP\p.ps1
   ```

   It asks once for your free [MalwareBazaar API key](https://auth.abuse.ch/); no GitHub account or token. It:
   - turns off Windows Update, SmartScreen and sleep;
   - tells Defender to leave FatBox alone and not to upload files;
   - installs the VC++ runtime, Python 3.13 and Git (each installer's signature is checked);
   - installs FatBox in `C:\fatbox` with its pinned libraries.
2. Shut the VM down. On the PC that runs VirtualBox, run `scripts\lab\lock-vm.ps1 -Vm "<VM name>"`: network
   cable out, clipboard, drag-and-drop and shared folders off.
3. On your PC, fill in `host.toml` ([HOST.md](HOST.md), "host.toml by hand").
4. Start the VM, then FatBox Host → **Snapshots → Make clean snapshot**.

## Update

Use **Update VM** in the app's Settings. It plugs the network in only for the update and never touches
`config.toml` or `data\`. Then make a new clean snapshot.

## Commands

In the VM, in PowerShell. These work with the network off. Fetch from the app instead of here: it plugs the
cable in, then out again.

```powershell
cd C:\fatbox
python -m fatbox list                                      # samples in this VM
python -m fatbox triage                                    # analyse everything pending
python -m fatbox import .\sample.zip --password infected   # add a password-zipped sample already in the VM
python -m fatbox baseline                                  # score 50 clean System32 files: which rules fire?
python -m fatbox baseline --max 200 --no-capa              # more files, faster (no code analysis)
python -m fatbox capa-compare --max 10                     # capa twice per sample: does the faster mode lose findings?
```

Reports: `data\reports\<sha256>\static.json` and `static.md`. A Revert deletes them in the VM; the app keeps
its own copies.

## Your own YARA rules (one PC)

Add `.yar` files to `rules\yara\` in FatBox's folder **on your PC** (subfolders are fine), commit them there
(`git add rules/yara; git commit -m "my rules"`) and click **Update VM**. From then on update with
`git pull --rebase`, which keeps your rules. Broken files are skipped with a warning.

Good free sets: YARA-Forge (core), Neo23x0 signature-base, ReversingLabs yara-rules.
