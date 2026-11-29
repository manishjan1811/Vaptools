<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
  <img alt="Vaptools: install 49 web-pentest tools with one command, on Linux and macOS" src="assets/banner-light.svg" width="100%">
</picture>

<p align="center">
  <img alt="Python 3.8 or newer" src="https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white">
  <img alt="Works on Linux and macOS" src="https://img.shields.io/badge/Linux%20%7C%20macOS-works-555555?logo=linux&logoColor=white">
  <img alt="49 tools" src="https://img.shields.io/badge/tools-49-2563eb">
  <img alt="MIT License" src="https://img.shields.io/badge/License-MIT-1f6feb">
  <a href="https://github.com/manishjan1811/Vaptools/actions/workflows/tests.yml"><img alt="Tests" src="https://github.com/manishjan1811/Vaptools/actions/workflows/tests.yml/badge.svg"></a>
</p>

<p align="center">
  <b>English</b> &nbsp;·&nbsp; <a href="README.hinglish.md">Hinglish me padho</a>
</p>

<p align="center">
  <a href="#-what-is-vaptools">What is it</a> &nbsp;·&nbsp;
  <a href="#-install-in-3-steps">Install</a> &nbsp;·&nbsp;
  <a href="#-choose-how-much-to-install">Choose tools</a> &nbsp;·&nbsp;
  <a href="#-i-want-to">I want to…</a> &nbsp;·&nbsp;
  <a href="#-problems-and-fixes">Problems</a> &nbsp;·&nbsp;
  <a href="#-for-experts">For experts</a>
</p>

> [!CAUTION]
> **These are security testing tools.** Use them only on systems you own, or where you have written permission:
> your own websites, bug bounty programs, CTFs and practice labs.

<br>

## 🧰 What is Vaptools?

Setting up security tools by hand takes hours. **Vaptools does it with one command.**

- ⚡ It installs up to **49 free tools** for web security testing
- ✅ It **starts each tool once** to prove that it really works
- 🔧 It **fixes** tools that are installed but broken, and **upgrades** tools that are too old (like dalfox v1)
- 🔁 You can stop it at any time. Run it again, and it continues where it stopped

Vaptools is made for **[Bugbro](https://github.com/manishjan1811/Bugbro)**, our website scanner. You can also use it on its own.

### What it installs

| Job | Tools |
|---|---|
| 🔎 Find sub-websites | subfinder, assetfinder, findomain, amass, puredns |
| 🟢 Check what is online | httpx, httprobe |
| 🚪 Find open ports | naabu, nmap, rustscan, masscan |
| 🔗 Collect links | katana, waybackurls, gauplus, hakrawler, waymore, paramspider |
| 📜 Read JavaScript | subjs, getJS, LinkFinder, SecretFinder |
| 🧪 Scan for problems | nuclei, dalfox, sqlmap, kxss, Corsy, subjack |
| 📂 Find hidden folders | feroxbuster, gobuster |
| 🧩 Helpers | jq, ripgrep, gf, uro, qsreplace, urldedupe, and more |

<br>

---

<br>

## ✅ Before you start

| | You need | Notes |
|:-:|---|---|
| 💻 | **Linux** or **macOS** | Linux: Ubuntu, Debian, Kali, Fedora, Arch, Alpine or openSUSE. On Windows, use [WSL](https://learn.microsoft.com/windows/wsl/install) |
| 🍺 | **Homebrew** (Mac only) | Install it from [brew.sh](https://brew.sh) first |
| 🐍 | **Python 3.8** or newer | Check with `python3 --version` |
| 🌐 | **Internet** | Vaptools downloads every tool |
| 🔑 | Your **computer password** | Linux asks for it once (for `sudo`) |

<br>

---

<br>

## 🚀 Install in 3 steps

### Step 1 · Open the Terminal

- **Mac:** press <kbd>Cmd</kbd> + <kbd>Space</kbd>, type **Terminal**, then press <kbd>Enter</kbd>
- **Linux:** press <kbd>Ctrl</kbd> + <kbd>Alt</kbd> + <kbd>T</kbd>

### Step 2 · Download Vaptools

```bash
git clone https://github.com/manishjan1811/Vaptools.git
cd Vaptools
```

> [!TIP]
> **No git?** Click the green **`<> Code`** button on this page, then **Download ZIP**, and open the ZIP.
> In the Terminal, type `cd` and one space, drag the **`Vaptools-main`** folder into the Terminal, and press <kbd>Enter</kbd>.

### Step 3 · Run it

```bash
python3 vaptools.py
```

The first run can take a long time, because it downloads and builds many tools. When it ends, you see a summary like this:

<p align="center"><img alt="Vaptools summary: every tool with a green tick, and 14 of 14 tools installed and healthy" src="screenshots/check.png" width="680"></p>

| You see | It means |
|:-:|---|
| 🟢 ✔ **green** | Installed and working |
| 🔴 ✘ **red** | Failed. See [Problems and fixes](#-problems-and-fixes) |
| 🟡 ▲ **yellow** | Outdated (in `--check`). A normal run upgrades it |
| ⚪ ○ **grey** | Skipped, because you did not choose it |

> [!IMPORTANT]
> **When it finishes, close the Terminal and open a new one.** Only then can your computer find the new tools.

> [!WARNING]
> On **Ubuntu, Debian and Kali**, Vaptools refreshes the package list (`apt update`) and installs only what it needs. It does **not** upgrade your whole system unless you add `--upgrade-system`.
> On **Arch**, it always runs `pacman -Syu` first, because Arch does not support installing packages without a full upgrade.
> If you don't want any system packages touched, run `python3 vaptools.py --no-system-packages` instead.
> On a **Mac**, never use `sudo` with Vaptools. Homebrew does not work as the admin user.

<br>

---

<br>

## 📦 Choose how much to install

| Choice | Tools | Command |
|---|:-:|---|
| 🟢 **Lite**: only the basics | 5 | `python3 vaptools.py --profile lite` |
| 🔵 **Recon**: the recon basics | 14 | `python3 vaptools.py --profile recon` |
| 🐞 **Bugbro**: exactly what Bugbro's 14 steps use | 33 | `python3 vaptools.py --profile bugbro` |
| 🟣 **Full**: everything (default) | 49 | `python3 vaptools.py` |
| 📝 **Pick from a list** | you choose | `python3 vaptools.py --tui` |

<br>

---

<br>

## 🧭 I want to…

| I want to… | Run this |
|---|---|
| See what is installed (changes nothing) | `python3 vaptools.py --check` |
| See all 49 tools and their groups | `python3 vaptools.py --list` |
| Install without any questions | `python3 vaptools.py --yes` |
| Install only some tools | `python3 vaptools.py --only httpx,nuclei` |
| Fix a broken tool | Run `python3 vaptools.py` again. It repairs broken tools |
| Remove some tools | `python3 vaptools.py --uninstall nuclei,dalfox` |
| See the plan, without installing | `python3 vaptools.py --dry-run` |

### Where things go

| What | Where |
|---|---|
| The tools (commands) | `/usr/local/bin` (on a Mac: Homebrew's `bin` folder) |
| Source code and Python environments | `~/tools` |
| A full log of every command | `~/tools/install.log` |
| Go and Rust paths | Added to `~/.bashrc`, `~/.zshrc` and `~/.profile` |

<br>

---

<br>

## 🆘 Problems and fixes

<details>
<summary>❌ <b>"command not found" after the install</b></summary>
<br>

Close the Terminal and open a new one. Or run `source ~/.zshrc` (Mac) or `source ~/.bashrc` (Linux).

</details>

<details>
<summary>❌ <b>A tool shows a red ✘</b></summary>
<br>

1. Run `python3 vaptools.py` again. Many failures are network problems, and a second run fixes them.
2. Still red? See the details for only that tool: `python3 vaptools.py --only <tool> -v`
3. Every command is also written to `~/tools/install.log`.

</details>

<details>
<summary>❌ <b>Mac: "Homebrew not found" or "Homebrew refuses to run as root"</b></summary>
<br>

- Install Homebrew from [brew.sh](https://brew.sh), open a new Terminal, then run Vaptools again.
- Don't type `sudo` before `python3 vaptools.py` on a Mac.

</details>

<details>
<summary>❌ <b>Linux: "Could not get lock" or "dpkg was interrupted"</b></summary>
<br>

Another update is running, or an old one stopped halfway. Wait for it to finish, or run:

```bash
sudo dpkg --configure -a && sudo apt-get -f install
```

Then run Vaptools again.

</details>

<details>
<summary>🐢 <b>It is slow, or the internet stopped</b></summary>
<br>

Vaptools retries by itself. You can press <kbd>Ctrl</kbd> + <kbd>C</kbd> at any time. Run the same command again later, and it continues where it stopped.

</details>

<br>

---

<br>

## 🔧 For experts

<details>
<summary><b>All options</b></summary>
<br>

| Option | What it does |
|---|---|
| `--check` | Read-only audit: installed, missing, broken or outdated. Changes nothing |
| `--dry-run` | Print the commands that would run. Runs nothing |
| `--list` | Show the tool catalog and the profiles of each tool |
| `--repair` | Quick fix for key tools only (naabu, arjun, subfinder, assetfinder, uro, SecretFinder launcher, gf patterns). A normal run heals everything |
| `--uninstall a,b` | Remove the named tools (binary, virtualenv and source) |
| `--prune` | Delete old repos and virtualenvs that are not in the catalog |
| `--profile lite\|recon\|bugbro\|full` | How many tools to install (default: `full`) |
| `--tui` | Interactive checklist to pick tools |
| `--only a,b` | Install or check only these tools (names as in `--list`) |
| `--tools-dir DIR` | Workspace for sources and virtualenvs (default: `~/tools`) |
| `--bin-dir DIR` | Where commands go (default: `/usr/local/bin`; Homebrew's `bin` on macOS). Use `~/.local/bin` to install without sudo |
| `--no-system-packages` | Never run apt, brew, dnf and so on. Only Go, pip, source and binary tools |
| `--upgrade-system` | Also upgrade the whole OS first (`apt-get upgrade`). Off by default |
| `-y`, `--yes` | Accept the defaults, ask nothing |
| `--no-verify` | Skip the health check of installed tools (faster re-run) |
| `-v`, `--verbose` | Show the raw output of every command |
| `--json` | Print only a machine-readable result |
| `--no-color` | Plain output (also honours `NO_COLOR`) |

![Vaptools --help](screenshots/help.png)

</details>

<details>
<summary><b>Pin tool versions</b></summary>
<br>

```bash
PIN_nuclei=v3.4.0 python3 vaptools.py --only nuclei      # pin one Go tool
PINS_FILE=pins.json python3 vaptools.py                  # pin many: {"nuclei": "v3.4.0", "httpx": "v1.6.9"}
```

A `pins.json` file next to `vaptools.py` is used by default. `AQUATONE_VER`, `RUSTSCAN_VER` and `FINDOMAIN_VER` pin the special binaries.

If an installed Go tool is not the pinned version, `--check` shows it as **outdated**, and a normal run installs the pinned version.

</details>

<details>
<summary><b>Exit codes</b></summary>
<br>

| Code | Meaning |
|:-:|---|
| `0` | Everything is OK |
| `1` | Something failed, is broken, outdated or missing |
| `2` | Fatal problem (sudo, wrong options) |
| `3` | No network |
| `130` | Stopped with <kbd>Ctrl</kbd> + <kbd>C</kbd> |

</details>

<br>

---

<br>

## 👉 Next: scan a website with Bugbro

Your tools are ready. **[Bugbro](https://github.com/manishjan1811/Bugbro)** uses them to check a website for common security problems, with a simple web page that shows every command it runs.

Launching your own website? **[GoLive Check](https://github.com/manishjan1811/golive-check)** checks it before it goes live (security headers, leaked files, keys in JavaScript, SEO and privacy) with one command.

<br>

<p align="center">
  Install responsibly. These tools are powerful, so use them only where you are allowed to. ❤️
  <br><br>
  Released under the <a href="LICENSE">MIT License</a> © Manish Jangra · <a href="https://manishjangra.life">manishjangra.life</a>
</p>
