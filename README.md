# FatBox

FatBox is an automated malware analysis lab that fits the machines you have: one PC or two, with the
controller on a real PC or inside a VM. It downloads real malware samples into an isolated analysis machine,
studies them without ever running them, and shows the results in a simple app on your PC.

> **For defensive research and education only.** FatBox handles live malware. Use it only with an isolated
> analysis machine, follow your local law and abuse.ch's terms, and never share the samples.
> See [SECURITY.md](SECURITY.md).

## How it works

```
  YOUR PC                                 ANALYSIS VM  (isolated, network off)
 ┌────────────────────────┐              ┌─────────────────────────────┐
 │ FatBox app             │──── asks ───>│ 1 Download   sha256 checked │ <── internet, only while
 │ · never holds a sample │              │ 2 Lock       password zip   │     fetching or updating
 │ · checks every reply   │<── reports ──│ 3 Analyse    never runs it  │
 │ · keeps your reports   │   JSON only  │                             │
 └────────────────────────┘              └─────────────────────────────┘
```

1. **Pick** samples from MalwareBazaar in the FatBox app on your PC.
2. **Fetch:** the VM goes online only long enough to download them, checks each sha256 and locks every
   file in a password zip. It is never stored as a plain file.
3. **Analyse:** the VM reads each file in memory and never runs it: file type, packer, imports, strings,
   code capabilities (capa), YARA, and a 0-100 risk score with the reasons.
4. **Read:** only the JSON report crosses back. Your PC checks it before showing it and keeps it in your library.
5. **Reset:** Revert puts the VM back to its clean snapshot. Your reports stay on your PC.

## Safety first

- Samples never leave the analysis machine; only text reports come back.
- Samples are stored locked and are never run.
- The app treats everything from the analysis machine as untrusted.
- The analysis machine is online only while it downloads or updates, and is cut off right after.

## Planned

1. **Dynamic analysis:** run a sample in a throwaway machine with fake internet and record what it does.
2. **More lab setups:** a Linux or Windows host with one or many isolated analysis machines.
3. **Upload your own file** to analyse.

## Limitations

- Static analysis only for now. VirtualBox and a Windows host only for now.
- The risk score is a heuristic and can flag some clean programs.

## Setup (one PC)

You need VirtualBox 7 and Git on your PC, a new VM with only Windows installed (powered off), and a free
[MalwareBazaar API key](https://auth.abuse.ch/).

1. **On your PC**, in PowerShell:
   ```powershell
   git clone https://github.com/Knight007-hash/fatbox-beta.git C:\fatbox-host
   cd C:\fatbox-host
   powershell -ExecutionPolicy Bypass -File .\scripts\setup-host.ps1
   ```
   Pick the VM and paste your key. The script starts the VM.
2. **In the VM**, sign in, open the **FATBOX** disc, double-click **Setup.cmd** and click **Yes**. Setup takes
   15-40 minutes. Nothing else is done by hand in the VM.
3. **On your PC**, when the script finishes, open **FatBox Host → Snapshots → Make clean snapshot**.

Other layouts (a VM built from a Windows ISO, two PCs): [HOST.md](HOST.md).

## Update

1. Run `git pull` in `C:\fatbox-host`.
2. Click **Quit** in FatBox Host, then open it again.
3. Start the VM, open **Settings** and click **Update VM**.
4. Open **Snapshots** and click **Make clean snapshot**.

On one PC, Update VM copies your PC's own FatBox code into the VM, so the VM never signs in to anything.
In a two-machine lab the VM downloads the update from GitHub itself.

## For developers

**Tests** (offline, no real malware):

```powershell
pip install --require-hashes -r requirements.txt; pip install pytest; python -m pytest -q
```

### Libraries (pinned)

`requirements.txt` is generated, never edited by hand. It pins every library, including the ones pulled
in indirectly, to one exact version with sha256 hashes, and allows only ready-made files (no building from
source). pip refuses any file whose hash differs. To upgrade (a dev machine, not the VM):

```powershell
python -m pip install pip-tools==7.6.2
# edit requirements.in only if you add or remove a library
python scripts/pin_deps.py        # newest versions that are at least 7 days old, with hashes
python scripts/check_deps.py --online
```

The capa rules and library signatures are not Python libraries: they are pinned files in `rules/capa/` and are
upgraded by hand with the `flare-capa` version (see `rules/capa/README.md`).

Open a PR. CI (`deps.yml`) checks the hashes, that every file exists for Windows + Python 3.13 and that
its native modules are built for 3.13 (`check_deps.py --wheels`), the 7-day wait and known vulnerabilities
(pip-audit); it also runs weekly on `main`. After merge: Update VM.

## License

MIT ([LICENSE](LICENSE)). Third-party rules in `rules/capa/` are Apache-2.0 (Mandiant).

## Special Hymns: 
To The All Father, O Old Great Master Sttled on the Old Mountain, O All Knowing One
ALL HAIL THE HOLY PRECENCE, ABU ALI. 
