<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-hinglish-dark.svg">
  <img alt="Vaptools: 49 web-pentest tools ek command se install karo, Linux aur macOS pe" src="assets/banner-hinglish-light.svg" width="100%">
</picture>

<p align="center">
  <img alt="Python 3.8 ya naya" src="https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white">
  <img alt="Linux aur macOS pe chalta hai" src="https://img.shields.io/badge/Linux%20%7C%20macOS-works-555555?logo=linux&logoColor=white">
  <img alt="49 tools" src="https://img.shields.io/badge/tools-49-2563eb">
  <img alt="MIT License" src="https://img.shields.io/badge/License-MIT-1f6feb">
  <a href="https://github.com/manishjan1811/Vaptools/actions/workflows/tests.yml"><img alt="Tests" src="https://github.com/manishjan1811/Vaptools/actions/workflows/tests.yml/badge.svg"></a>
</p>

<p align="center">
  <a href="README.md">Read in English</a> &nbsp;·&nbsp; <b>Hinglish</b>
</p>

<p align="center">
  <a href="#-vaptools-kya-hai">Kya hai</a> &nbsp;·&nbsp;
  <a href="#-3-steps-me-install-karo">Install</a> &nbsp;·&nbsp;
  <a href="#-kitna-install-karna-hai-chuno">Tools chuno</a> &nbsp;·&nbsp;
  <a href="#-mujhe-karna-hai">Mujhe karna hai…</a> &nbsp;·&nbsp;
  <a href="#-problems-aur-unka-hal">Problems</a> &nbsp;·&nbsp;
  <a href="#-experts-ke-liye">Experts ke liye</a>
</p>

> [!CAUTION]
> **Ye security testing tools hain.** Inhe sirf wahan use karo jo tumhara hai, ya jiski likhit permission hai:
> apni websites, bug bounty programs, CTFs aur practice labs.

<br>

## 🧰 Vaptools kya hai?

Security tools haath se setup karne me ghante lagte hain. **Vaptools ye kaam ek command me karta hai.**

- ⚡ Web security testing ke **49 free tools** tak install karta hai
- ✅ Har tool ko **ek baar chala ke** check karta hai ki wo sach me kaam karta hai
- 🔧 Jo tools install hain par toote hue hain, unhe **theek** karta hai, aur bahut purane tools (jaise dalfox v1) ko **upgrade** karta hai
- 🔁 Kabhi bhi rok sakte ho. Dobara chalao, wahin se aage badhega jahan ruka tha

Vaptools hamare website scanner **[Bugbro](https://github.com/manishjan1811/Bugbro)** ke liye bana hai. Ise akele bhi use kar sakte ho.

### Kya-kya install karta hai

| Kaam | Tools |
|---|---|
| 🔎 Sub-websites dhundhna | subfinder, assetfinder, findomain, amass, puredns |
| 🟢 Kya online hai, check karna | httpx, httprobe |
| 🚪 Khule ports dhundhna | naabu, nmap, rustscan, masscan |
| 🔗 Links collect karna | katana, waybackurls, gauplus, hakrawler, waymore, paramspider |
| 📜 JavaScript padhna | subjs, getJS, LinkFinder, SecretFinder |
| 🧪 Problems scan karna | nuclei, dalfox, sqlmap, kxss, Corsy, subjack |
| 📂 Chhupe folders dhundhna | feroxbuster, gobuster |
| 🧩 Helpers | jq, ripgrep, gf, uro, qsreplace, urldedupe, aur bhi |

<br>

---

<br>

## ✅ Shuru karne se pehle

| | Kya chahiye | Notes |
|:-:|---|---|
| 💻 | **Linux** ya **macOS** | Linux: Ubuntu, Debian, Kali, Fedora, Arch, Alpine ya openSUSE. Windows pe [WSL](https://learn.microsoft.com/windows/wsl/install) use karo |
| 🍺 | **Homebrew** (sirf Mac) | Pehle [brew.sh](https://brew.sh) se install karo |
| 🐍 | **Python 3.8** ya naya | `python3 --version` se check karo |
| 🌐 | **Internet** | Vaptools har tool download karta hai |
| 🔑 | Computer ka **password** | Linux ek baar maangta hai (`sudo` ke liye) |

<br>

---

<br>

## 🚀 3 steps me install karo

### Step 1 · Terminal kholo

- **Mac:** <kbd>Cmd</kbd> + <kbd>Space</kbd> dabao, **Terminal** likho, phir <kbd>Enter</kbd> dabao
- **Linux:** <kbd>Ctrl</kbd> + <kbd>Alt</kbd> + <kbd>T</kbd> dabao

### Step 2 · Vaptools download karo

```bash
git clone https://github.com/manishjan1811/Vaptools.git
cd Vaptools
```

> [!TIP]
> **git nahi hai?** Is page pe hare **`<> Code`** button pe click karo, phir **Download ZIP**, aur ZIP kholo.
> Terminal me `cd` likho aur ek space do, **`Vaptools-main`** folder ko Terminal me drag karo, aur <kbd>Enter</kbd> dabao.

### Step 3 · Chalao

```bash
python3 vaptools.py
```

Pehli baar me kaafi time lag sakta hai, kyunki ye bahut saare tools download aur build karta hai. Khatam hone pe aisi summary dikhegi:

<p align="center"><img alt="Vaptools summary: har tool ke aage hara tick, aur 14 of 14 tools installed and healthy" src="screenshots/check.png" width="680"></p>

| Tumhe dikhe | Matlab |
|:-:|---|
| 🟢 ✔ **hara** | Install ho gaya aur kaam kar raha hai |
| 🔴 ✘ **laal** | Fail hua. [Problems aur unka hal](#-problems-aur-unka-hal) dekho |
| 🟡 ▲ **peela** | Purana version (`--check` me). Normal run use upgrade kar deta hai |
| ⚪ ○ **grey** | Skip hua, kyunki tumne use chuna nahi |

> [!IMPORTANT]
> **Khatam hone ke baad Terminal band karo aur naya kholo.** Tabhi computer naye tools dhundh payega.

> [!WARNING]
> **Ubuntu, Debian aur Kali** pe Vaptools sirf package list refresh karta hai (`apt update`) aur wahi install karta hai jo chahiye. Poora system tab hi upgrade hota hai jab tum `--upgrade-system` lagao.
> **Arch** pe ye hamesha pehle `pacman -Syu` chalata hai, kyunki Arch me full upgrade ke bina packages install karna supported nahi hai.
> Agar system packages bilkul nahi chhoone, to `python3 vaptools.py --no-system-packages` chalao.
> **Mac** pe Vaptools ke saath kabhi `sudo` mat lagao. Homebrew admin user se kaam nahi karta.

<br>

---

<br>

## 📦 Kitna install karna hai, chuno

| Choice | Tools | Command |
|---|:-:|---|
| 🟢 **Lite**: sirf basic | 5 | `python3 vaptools.py --profile lite` |
| 🔵 **Recon**: recon ke basic tools | 14 | `python3 vaptools.py --profile recon` |
| 🐞 **Bugbro**: bilkul wahi jo Bugbro ke 14 steps use karte hain | 33 | `python3 vaptools.py --profile bugbro` |
| 🟣 **Full**: sab kuch (default) | 49 | `python3 vaptools.py` |
| 📝 **List se khud chuno** | tumhari marzi | `python3 vaptools.py --tui` |

<br>

---

<br>

## 🧭 Mujhe karna hai…

| Mujhe karna hai… | Ye chalao |
|---|---|
| Dekhna ki kya install hai (kuch nahi badalta) | `python3 vaptools.py --check` |
| Saare 49 tools aur unke groups dekhna | `python3 vaptools.py --list` |
| Bina kisi sawaal ke install karna | `python3 vaptools.py --yes` |
| Sirf kuch tools install karna | `python3 vaptools.py --only httpx,nuclei` |
| Toota hua tool theek karna | `python3 vaptools.py` dobara chalao. Ye toote tools theek kar deta hai |
| Kuch tools hatana | `python3 vaptools.py --uninstall nuclei,dalfox` |
| Bina install kiye plan dekhna | `python3 vaptools.py --dry-run` |

### Cheezein kahan jaati hain

| Kya | Kahan |
|---|---|
| Tools (commands) | `/usr/local/bin` (Mac pe: Homebrew ka `bin` folder) |
| Source code aur Python environments | `~/tools` |
| Har command ka poora log | `~/tools/install.log` |
| Go aur Rust ke paths | `~/.bashrc`, `~/.zshrc` aur `~/.profile` me jode jaate hain |

<br>

---

<br>

## 🆘 Problems aur unka hal

<details>
<summary>❌ <b>Install ke baad "command not found"</b></summary>
<br>

Terminal band karke naya kholo. Ya `source ~/.zshrc` (Mac) ya `source ~/.bashrc` (Linux) chalao.

</details>

<details>
<summary>❌ <b>Kisi tool ke aage laal ✘ hai</b></summary>
<br>

1. `python3 vaptools.py` dobara chalao. Zyada-tar failures network ki wajah se hote hain, aur doosri baar me theek ho jaate hain.
2. Phir bhi laal? Sirf us tool ki details dekho: `python3 vaptools.py --only <tool> -v`
3. Har command `~/tools/install.log` me bhi likhi jaati hai.

</details>

<details>
<summary>❌ <b>Mac: "Homebrew not found" ya "Homebrew refuses to run as root"</b></summary>
<br>

- [brew.sh](https://brew.sh) se Homebrew install karo, naya Terminal kholo, phir Vaptools dobara chalao.
- Mac pe `python3 vaptools.py` se pehle `sudo` mat likho.

</details>

<details>
<summary>❌ <b>Linux: "Could not get lock" ya "dpkg was interrupted"</b></summary>
<br>

Koi aur update chal raha hai, ya pichhla update beech me ruk gaya. Uske khatam hone ka intezaar karo, ya ye chalao:

```bash
sudo dpkg --configure -a && sudo apt-get -f install
```

Phir Vaptools dobara chalao.

</details>

<details>
<summary>🐢 <b>Bahut slow hai, ya internet band ho gaya</b></summary>
<br>

Vaptools khud retry karta hai. <kbd>Ctrl</kbd> + <kbd>C</kbd> kabhi bhi daba sakte ho. Baad me wahi command dobara chalao, wahin se aage badhega jahan ruka tha.

</details>

<br>

---

<br>

## 🔧 Experts ke liye

<details>
<summary><b>Saare options</b></summary>
<br>

| Option | Kya karta hai |
|---|---|
| `--check` | Sirf audit: installed, missing, broken ya outdated. Kuch nahi badalta |
| `--dry-run` | Jo commands chalengi wo print karta hai. Kuch chalata nahi |
| `--list` | Tool catalog aur har tool ki profiles dikhata hai |
| `--repair` | Sirf key tools ka quick fix (naabu, arjun, subfinder, assetfinder, uro, SecretFinder launcher, gf patterns). Normal run sab theek karta hai |
| `--uninstall a,b` | Naam wale tools hatata hai (binary, virtualenv aur source) |
| `--prune` | Purane repos aur virtualenvs hatata hai jo catalog me nahi hain |
| `--profile lite\|recon\|bugbro\|full` | Kitne tools install karne hain (default: `full`) |
| `--tui` | Tools chunne ke liye checklist |
| `--only a,b` | Sirf ye tools install ya check karo (naam `--list` jaise) |
| `--tools-dir DIR` | Sources aur virtualenvs ka folder (default: `~/tools`) |
| `--bin-dir DIR` | Commands kahan jaayein (default: `/usr/local/bin`; macOS pe Homebrew ka `bin`). Bina sudo ke liye `~/.local/bin` use karo |
| `--no-system-packages` | apt, brew, dnf wagairah kabhi nahi chalata. Sirf Go, pip, source aur binary tools |
| `--upgrade-system` | Pehle poora OS bhi upgrade karta hai (`apt-get upgrade`). Default me band |
| `-y`, `--yes` | Defaults maan leta hai, kuch nahi poochta |
| `--no-verify` | Installed tools ka health check skip karta hai (tez re-run) |
| `-v`, `--verbose` | Har command ka raw output dikhata hai |
| `--json` | Sirf machine-readable result |
| `--no-color` | Bina rang ka output (`NO_COLOR` bhi maanta hai) |

![Vaptools --help](screenshots/help.png)

</details>

<details>
<summary><b>Tool versions pin karo</b></summary>
<br>

```bash
PIN_nuclei=v3.4.0 python3 vaptools.py --only nuclei      # ek Go tool pin karo
PINS_FILE=pins.json python3 vaptools.py                  # kai pin karo: {"nuclei": "v3.4.0", "httpx": "v1.6.9"}
```

`vaptools.py` ke paas rakhi `pins.json` file apne aap use hoti hai. `AQUATONE_VER`, `RUSTSCAN_VER` aur `FINDOMAIN_VER` special binaries pin karte hain.

Agar koi installed Go tool pinned version ka nahi hai, to `--check` use **outdated** dikhata hai, aur normal run pinned version install kar deta hai.

</details>

<details>
<summary><b>Exit codes</b></summary>
<br>

| Code | Matlab |
|:-:|---|
| `0` | Sab theek hai |
| `1` | Kuch fail, broken, outdated ya missing hai |
| `2` | Badi problem (sudo, galat options) |
| `3` | Internet nahi hai |
| `130` | <kbd>Ctrl</kbd> + <kbd>C</kbd> se roka gaya |

</details>

<br>

---

<br>

## 👉 Aage: Bugbro se website scan karo

Tumhare tools ready hain. **[Bugbro](https://github.com/manishjan1811/Bugbro)** inhi tools se website me common security problems dhundhta hai, ek simple web page ke saath jo har chalti command dikhata hai.

Apni website launch kar rahe ho? **[GoLive Check](https://github.com/manishjan1811/golive-check)** use live hone se pehle check karta hai (security headers, leaked files, JavaScript me keys, SEO aur privacy), ek command se.

<br>

<p align="center">
  Zimmedari se install karo. Ye tools powerful hain, inhe sirf wahan use karo jahan permission hai. ❤️
  <br><br>
  Released under the <a href="LICENSE">MIT License</a> © Manish Jangra · <a href="https://manishjangra.life">manishjangra.life</a>
</p>
