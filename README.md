# 🧰 Vaptools

**Vaptools is a one-command installer for the web-pentesting toolset.**
Instead of installing 30+ recon and scanning tools by hand, you run one script and Vaptools sets them
all up for you — the right way for your system (Linux or macOS), with versions that work together.

It's the companion installer for [**Bugbro**](https://github.com/manishjan1811/Bugbro) (the scanner),
but you can use it on its own too.

> *VAP = Vulnerability Assessment & Pentesting.* Vaptools is the hardened, reliable rewrite of an older
> installer — it checks that each tool actually works, never breaks your system on `--check`, and tells
> you clearly what succeeded and what didn't.

---

## ⚠️ Please read first

These are **security testing tools**. Install and use them only for **authorised testing, bug bounty,
CTFs, and learning**. Do not use them against systems you don't own or have permission to test.

---

## What it installs

Vaptools installs the popular, well-known tools used for web recon and testing, for example:

- **Subdomains:** subfinder, findomain, assetfinder, amass
- **Live/HTTP:** httpx, httprobe
- **Ports:** naabu, rustscan, nmap, masscan
- **URLs & crawling:** waybackurls, gau+, katana, hakrawler, gf, qsreplace
- **Params & JS:** arjun, paramspider, subjs, getJS, LinkFinder
- **Scanners:** nuclei, dalfox, sqlmap, kxss, subjack, Corsy
- **Secrets:** SecretFinder, and helpers like uro, duplicut, urldedupe
- …and more.

It picks the best install method for each tool (system package, Go, pip/pipx, prebuilt binary, or
source build) and falls back automatically if one way isn't available.

---

## 📸 What it looks like

![Vaptools --help](screenshots/help.png)

---

## Requirements

- **Linux or macOS**
- **Python 3.8+**
- A package manager it can use: `apt`, `dnf`, `pacman`, `apk`, `zypper`, or **Homebrew** on macOS
- Internet access
- `sudo` (for system packages) — it asks once and remembers for the run

---

## Install

```bash
git clone https://github.com/manishjan1811/Vaptools.git vaptools
cd vaptools
python3 vaptools.py
```

That's it. Grab a coffee — the first run can take a while because it's building/downloading many tools.
When it finishes you'll get a clear summary table of what's **OK**, **skipped**, or **failed**.

---

## Common commands

```bash
# install everything (default)
python3 vaptools.py

# just check what's installed — changes nothing
python3 vaptools.py --check

# install a smaller set
python3 vaptools.py --profile lite      # the essentials
python3 vaptools.py --profile recon     # recon-focused set
python3 vaptools.py --profile full      # everything (default)

# pick tools interactively
python3 vaptools.py --tui

# install only specific tools
python3 vaptools.py --only httpx,nuclei,subfinder

# see what WOULD happen, without installing
python3 vaptools.py --dry-run

# fix a broken/partial install
python3 vaptools.py --repair

# remove tools
python3 vaptools.py --uninstall nuclei,dalfox
```

### Useful options

| Option | Meaning |
|--------|---------|
| `--check` | Audit only — never installs or changes anything |
| `--profile lite\|recon\|full` | How many tools to install (default: `full`) |
| `--tui` | Interactive checkbox menu to pick tools |
| `--only a,b,c` | Install just these tools |
| `--dry-run` | Show the plan without doing it |
| `--repair` | Re-link / reinstall anything broken |
| `--uninstall a,b` | Remove specific tools |
| `--prune` | Remove old/unused repos and virtualenvs |
| `--no-system-packages` | Don't touch `apt`/`brew` (use only Go/pip/binaries) |
| `--tools-dir PATH` | Where to keep source builds & virtualenvs |
| `--yes` | Don't ask questions — accept defaults |

See all options with `python3 vaptools.py --help`.

---

## Where things go

- Command-line tools are linked into a `bin` directory on your `PATH` (usually `/usr/local/bin`).
- Source builds and Python virtualenvs live under the tools directory (default `~/pentest-tools`, or `--tools-dir`).
- A full log of the run is saved to `<tools-dir>/install.log`.

After installing, open a **new terminal** (or re-source your shell profile) so the new tools are on your `PATH`.

---

## Troubleshooting

- **"command not found" after install** — open a new terminal, or run `source ~/.bashrc` / `source ~/.zshrc`.
- **A tool failed** — re-run with `python3 vaptools.py --repair`, or `--only <tool>` to retry just that one.
- **No package manager found (macOS)** — install [Homebrew](https://brew.sh) first, then re-run.
- **Behind a proxy / slow network** — Vaptools retries automatically; just run it again if something times out.

---

## Then what?

Once your tools are installed, point **Bugbro** at a target you're allowed to test:

👉 https://github.com/manishjan1811/Bugbro

```bash
python3 bugbro.py example.com
```

---

*Install responsibly. These tools are powerful — use them only where you're allowed to. ❤️*

---

## License

Released under the [MIT License](LICENSE) © Manish Jangra · [manishjangra.life](https://manishjangra.life)
