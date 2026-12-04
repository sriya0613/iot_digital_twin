"""conftest.py — one pytest entry point for the whole repo (IMP-17).

    python3 -m pytest -q                      # from the repo root
    python3 -m pytest -q /path/to/repo        # or from any other directory

* Every test runs with the repo root as the working directory (the tests open relative paths such as
  samples/ and data/).
* Script-style test files (module-level checks ending in sys.exit, no test_ functions) are run as one test
  each: `python3 <file>` from the repo root, pass = exit code 0. Previously pytest collected them as 0 tests
  (tests/test_alerts.py, test_loop.py, test_watchdog.py) or crashed at collection (persond/test_step*.py).
"""
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.abspath(__file__))
SCRIPT_TESTS = sorted(
    ["tests/test_alerts.py", "tests/test_loop.py", "tests/test_watchdog.py"]
    + ["persond/" + f for f in os.listdir(os.path.join(ROOT, "persond")) if f.startswith("test_step") and f.endswith(".py")]
)


def pytest_configure(config):
    os.chdir(ROOT)
    if ROOT not in sys.path:
        sys.path.insert(0, ROOT)


class ScriptItem(pytest.Item):
    def __init__(self, *, rel, **kw):
        super().__init__(**kw)
        self.rel = rel

    def runtest(self):
        if self.rel.endswith("test_step7_dashboard.py"):
            pytest.importorskip("streamlit")
        p = subprocess.run([sys.executable, self.rel], cwd=ROOT, capture_output=True, text=True, timeout=600)
        if p.returncode != 0:
            raise AssertionError("%s exited %d\n%s\n%s" % (self.rel, p.returncode, p.stdout[-3000:], p.stderr[-3000:]))

    def repr_failure(self, excinfo):
        return str(excinfo.value)

    def reportinfo(self):
        return self.path, 0, "script %s" % self.rel


class ScriptFile(pytest.File):
    def collect(self):
        yield ScriptItem.from_parent(self, name="script", rel=os.path.relpath(str(self.path), ROOT))


def pytest_pycollect_makemodule(module_path, parent):
    if os.path.relpath(str(module_path), ROOT) in SCRIPT_TESTS:
        return ScriptFile.from_parent(parent, path=module_path)
    return None
