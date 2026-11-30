"""Tests for vaptools.py (stdlib only).

vaptools.py is a script that does its work at import time, so these tests either run it as a
subprocess in read-only modes (--help, --list, --check) or pull single pure functions out of the
source with `ast`. Nothing here installs, upgrades or removes anything.
"""
import ast
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from typing import Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "vaptools.py"
SOURCE = SCRIPT.read_text(encoding="utf-8")


def run_script(*args, env=None, timeout=120):
    e = dict(os.environ, NO_COLOR="1")
    if env:
        e.update(env)
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True,
                          timeout=timeout, env=e, cwd=tempfile.gettempdir())


def load_functions(*names):
    """Compile only the named top-level functions from vaptools.py into a namespace."""
    tree = ast.parse(SOURCE)
    nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in names]
    missing = set(names) - {n.name for n in nodes}
    if missing:
        raise AssertionError(f"functions not found in vaptools.py: {missing}")
    module = ast.Module(body=nodes, type_ignores=[])
    ns = {"re": re, "Optional": Optional, "Tuple": Tuple}
    exec(compile(module, str(SCRIPT), "exec"), ns)
    return ns


def fake_tool(folder: Path, name: str, help_text: str, version_text: str = "") -> Path:
    """A tiny executable that answers -h and --version like a real tool would."""
    p = folder / name
    p.write_text(textwrap.dedent(f"""\
        #!/bin/sh
        case "$1" in
          --version|-version|version) printf '%s\\n' {version_text!r} ;;
          *) printf '%s\\n' {help_text!r} ;;
        esac
        exit 0
        """))
    p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return p


class PureFunctions(unittest.TestCase):
    def setUp(self):
        self.ns = load_functions("_vtuple", "version_problem")

    def test_vtuple(self):
        v = self.ns["_vtuple"]
        self.assertEqual(v("v2.13.1"), (2, 13, 1))
        self.assertEqual(v("2.13.1-dev"), (2, 13, 1))
        self.assertEqual(v("1.2"), (1, 2))
        self.assertEqual(v("-"), ())
        self.assertLess(v("1.2.0"), v("2.0.0"))
        self.assertLess(v("2.9.9"), v("2.10.0"))

    def test_minimum_version(self):
        vp = self.ns["version_problem"]
        self.assertIn("older than 2.0.0", vp("1.2.0", "2.0.0", None))
        self.assertIsNone(vp("2.13.1", "2.0.0", None))
        self.assertIsNone(vp("2.0.0", "2.0.0", "latest"))

    def test_unknown_version_is_never_flagged(self):
        vp = self.ns["version_problem"]
        self.assertIsNone(vp("-", "2.0.0", None))
        self.assertIsNone(vp("", "2.0.0", None))
        self.assertIsNone(vp("dev", "2.0.0", None))

    def test_pins_win_over_minimum(self):
        vp = self.ns["version_problem"]
        self.assertIn("pins ask for 3.4.0", vp("3.7.1", None, "v3.4.0"))
        self.assertIsNone(vp("3.4.0", None, "v3.4.0"))
        # a deliberate pin below the minimum is respected
        self.assertIsNone(vp("1.2.0", "2.0.0", "v1.2.0"))


class SourceFacts(unittest.TestCase):
    def test_v2_module_paths(self):
        self.assertIn('"github.com/hahwul/dalfox/v2@', SOURCE.replace("f\"", "\""))
        self.assertIn("github.com/hahwul/dalfox/v2@", SOURCE)
        self.assertIn("github.com/003random/getJS/v2@", SOURCE)
        self.assertNotRegex(SOURCE, r"github\.com/hahwul/dalfox@")
        self.assertNotRegex(SOURCE, r"github\.com/003random/getJS@")

    def test_no_hardcoded_sudo_in_commands(self):
        # every privileged command must go through SUDO / BIN_SUDO, so root without sudo works
        # (sudo's own credential checks, `sudo -n true` / `sudo -v`, run only when not root: allowed)
        offenders = [line.strip() for line in SOURCE.splitlines()
                     if re.search(r'\[\s*"sudo"\s*,', line) and "SUDO =" not in line
                     and not re.search(r'"sudo"\s*,\s*"-(n|v)"', line)]
        self.assertEqual(offenders, [])

    def test_apt_upgrade_is_opt_in(self):
        idx = SOURCE.index('"apt-get", "upgrade"')
        guard = SOURCE.rfind("if args.upgrade_system", 0, idx)
        self.assertNotEqual(guard, -1)
        self.assertLess(idx - guard, 200, "apt-get upgrade must sit right under the --upgrade-system guard")

    def test_go_paths_are_prepended_in_profiles(self):
        self.assertIn('export PATH="$GOBIN:', SOURCE)
        self.assertNotIn('export PATH="$PATH:$GOBIN', SOURCE)


class Cli(unittest.TestCase):
    def test_help_mentions_new_options(self):
        r = run_script("--help")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--upgrade-system", r.stdout)
        self.assertIn("bugbro", r.stdout)

    def test_list_has_bugbro_profile(self):
        r = run_script("--list", "--no-color")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("bugbro", r.stdout)
        rows = {}
        for line in r.stdout.splitlines():
            m = re.match(r"^\s{3}(\S+)\s+((?:[✔·+.]\s+){4})", line)
            if m:
                rows[m.group(1)] = re.findall(r"[✔·+.]", m.group(2))
        self.assertTrue(rows, r.stdout)
        ok = {"✔", "+"}
        bugbro_col = 2
        for tool in ("dalfox", "nuclei", "feroxbuster", "httpx", "getJS"):
            self.assertIn(rows[tool][bugbro_col], ok, tool)
        for tool in ("amass", "loxs", "Gxss"):
            self.assertNotIn(rows[tool][bugbro_col], ok, tool)

    def test_bad_profile_is_rejected(self):
        r = run_script("--profile", "nope")
        self.assertEqual(r.returncode, 2)


class CheckModeOutdated(unittest.TestCase):
    """--check with fake tools in a private --bin-dir: read-only, so it is safe to run anywhere."""

    def check(self, tools):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            for name, (help_text, version_text) in tools.items():
                fake_tool(folder, name, help_text, version_text)
            r = run_script("--check", "--json", "--only", ",".join(tools), "--bin-dir", str(folder),
                           env={"PATH": f"{folder}{os.pathsep}{os.environ.get('PATH', '')}"})
            try:
                data = json.loads(r.stdout[r.stdout.index("{"):])
            except ValueError:
                self.fail(f"no JSON in output:\n{r.stdout}\n{r.stderr}")
            return r.returncode, {row["tool"]: row for row in data["summary"]}

    def test_old_dalfox_is_outdated(self):
        rc, rows = self.check({"dalfox": ("Usage: dalfox [flags]", "v1.2.0")})
        self.assertEqual(rows["dalfox"]["status"], "OUTDATED", rows)
        self.assertIn("older than 2.0.0", rows["dalfox"]["note"])
        self.assertEqual(rc, 1)

    def test_current_dalfox_is_ok(self):
        rc, rows = self.check({"dalfox": ("Usage: dalfox [flags]", "v2.13.1")})
        self.assertEqual(rows["dalfox"]["status"], "OK", rows)
        self.assertEqual(rc, 0)

    def test_homebrew_managed_tools_are_left_to_brew(self):
        # A binary that lives in a Homebrew Cellar is never replaced by hand (that would write through
        # the symlink into the Cellar); `brew upgrade` keeps it current, so it is not flagged.
        with tempfile.TemporaryDirectory() as d:
            cellar = Path(d) / "Cellar" / "dalfox" / "1.2.0" / "bin"
            cellar.mkdir(parents=True)
            fake_tool(cellar, "dalfox", "Usage: dalfox [flags]", "v1.2.0")
            bindir = Path(d) / "bin"
            bindir.mkdir()
            (bindir / "dalfox").symlink_to(cellar / "dalfox")
            r = run_script("--check", "--json", "--only", "dalfox", "--bin-dir", str(bindir),
                           env={"PATH": f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}"})
            data = json.loads(r.stdout[r.stdout.index("{"):])
            row = {x["tool"]: x for x in data["summary"]}["dalfox"]
            self.assertEqual(row["status"], "OK", row)

    def test_getjs_v1_vs_v2(self):
        rc, rows = self.check({"getJS": ("Usage of getJS:\n  -input string\n  -complete", "")})
        self.assertEqual(rows["getJS"]["status"], "OUTDATED", rows)
        rc, rows = self.check({"getJS": ("Usage of getJS:\n  -input string\n  -threads int", "")})
        self.assertEqual(rows["getJS"]["status"], "OK", rows)


if __name__ == "__main__":
    unittest.main(verbosity=2)
