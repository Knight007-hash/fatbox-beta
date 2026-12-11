# Security

## Reporting a vulnerability

Please report security problems privately with GitHub's **Report a vulnerability** button (Security tab →
Advisories), not in a public issue. Say how to reproduce it, what it lets someone do, and your FatBox version
(shown on the Lab tab). Expect a first reply within 7 days. Only the latest version gets fixes.

**Never attach a sample**, a `*.zip.quarantine` file or your `data\` folder. A sha256 or a harmless file that
shows the problem is enough.

**In scope:** anything that breaks FatBox's isolation, such as:

- a sample leaving the analysis VM, stored unlocked on disk, or run;
- text or data from the VM or a sample source that attacks the app on your PC (script injection, path traversal,
  a crash);
- the app reachable from another computer or from the VM, or without its access token;
- a way around the gate or the pinned key in a two-machine lab;
- the VM's network left on after a fetch or update;
- a leaked key or password;
- a crafted file that stops all later analysis.

**Not in scope:** bugs in VirtualBox, Windows or MalwareBazaar themselves (report those to their makers), and a
wrong score on a file (open a normal issue).

## Using it safely

- Keep samples in the analysis VM. FatBox opens them in memory only: never extract a `*.zip.quarantine` file, and
  never copy one to your PC.
- Keep clipboard, drag-and-drop and shared folders between your PC and the VM off, and USB passthrough too.
- Leave the VM's network to FatBox. After a manual **Connect**, disconnect again.
- Don't sign in to any account inside the VM, and don't reuse its password anywhere.
- Keep antivirus on and VirtualBox updated on your PC. An escape bug in VirtualBox would get past everything here.
- The app listens on `127.0.0.1` only and its address holds an access token: don't share that address, and don't
  expose the app with port forwarding or a reverse proxy.
- Go back to the clean snapshot (**Revert**) when you are done. Your reports stay on your PC.
- Never commit `config.toml`, `host.toml`, keys, samples or reports, and don't post them in issues.
