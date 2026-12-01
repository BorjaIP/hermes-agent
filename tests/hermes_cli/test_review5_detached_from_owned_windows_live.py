"""REVIEW PROBE (not for merge): a detached child started BY an owned child must still outlive the owner.

The owner (gateway-like) spawns an owned child through ``spawn_owned``; that child (a slash worker /
code kernel stand-in) launches a must-outlive child through ``popen_detached``. The owner is then
TerminateProcess'd. The owned child must die; the detached grandchild must stay alive (it is meant to
outlive its parent, as ``hermes update`` / a relaunch watcher is).
"""
from __future__ import annotations

import ctypes
import json
import subprocess
import sys
from ctypes import wintypes
from pathlib import Path

import pytest

pytestmark = pytest.mark.platforms("windows")

_REPO_ROOT = Path(__file__).resolve().parents[2]
_CREATE_SUSPENDED = 0x00000004
_PYTHON = getattr(sys, "_base_executable", None) or sys.executable

_PARENT = """\
import json, os, site, subprocess, sys, time
for entry in {path!r}:
    site.addsitedir(entry)
sys.path.insert(0, {repo!r})
from hermes_cli import process_identity
attached = process_identity.attach_self_to_kill_on_close_job()
child_src = (
    "import os, sys, subprocess\\n"
    "for e in %r: __import__('site').addsitedir(e)\\n"
    "sys.path.insert(0, %r)\\n"
    "from hermes_cli._subprocess_compat import popen_detached\\n"
    "d = popen_detached([sys.executable, '-c', 'import time; time.sleep(120)'], stdin=subprocess.DEVNULL, "
    "stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\\n"
    "open(sys.argv[1] + '.tmp', 'w').write(str(d.pid)); os.replace(sys.argv[1] + '.tmp', sys.argv[1])\\n"
    "import time; time.sleep(120)\\n") % ({path!r}, {repo!r})
quiet = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
owned = process_identity.spawn_owned([sys.executable, "-c", child_src, {out!r} + ".detached"], purpose="probe", **quiet)
with open({out!r} + ".tmp", "w", encoding="utf-8") as fh:
    json.dump({{"attached": attached, "owned": owned.pid}}, fh)
os.replace({out!r} + ".tmp", {out!r})
time.sleep(120)
"""


def _kernel32():
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    k.AssignProcessToJobObject.restype = wintypes.BOOL
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    k.CloseHandle.restype = wintypes.BOOL
    return k


@pytest.mark.parametrize("job_flags", [(), (0,), (0x0800,), (0, 0x1000)],
                         ids=["no-enclosing-job", "host-forbids-breakaway", "host-allows-breakaway",
                              "ide-then-launcher"])
def test_detached_child_of_an_owned_child_outlives_the_owner(tmp_path, job_flags):
    import psutil

    from hermes_cli.update_lock import new_kill_on_close_job, resume_suspended_child
    from tests.waiting import wait_until

    k = _kernel32()
    out = tmp_path / "children.json"
    script = tmp_path / "parent.py"
    script.write_text(_PARENT.format(path=[p for p in sys.path if p], repo=str(_REPO_ROOT), out=str(out)),
                      encoding="utf-8")
    jobs = [new_kill_on_close_job(f) for f in job_flags]
    pids: dict[str, int] = {}
    try:
        parent = subprocess.Popen([_PYTHON, "-I", str(script)], cwd=str(tmp_path), creationflags=_CREATE_SUSPENDED)
        for job in jobs:
            assert k.AssignProcessToJobObject(job, int(parent._handle)), ctypes.get_last_error()
        resume_suspended_child(parent)
        det_file = Path(f"{out}.detached")
        wait_until(lambda: (out.exists() and det_file.exists()) or parent.poll() is not None,
                   timeout=60, what="children")
        assert out.exists() and det_file.exists(), f"parent exited {parent.poll()}"
        report = json.loads(out.read_text(encoding="utf-8-sig"))
        pids = {"owned": report["owned"], "detached": int(det_file.read_text(encoding="utf-8-sig"))}
        procs = {n: psutil.Process(p) for n, p in pids.items()}
        parent.kill()
        parent.wait(timeout=30)
        psutil.wait_procs([procs["owned"]], timeout=10)
        alive = {n: p.is_running() for n, p in procs.items()}
        print("PROBE", job_flags, report["attached"], alive)
        assert alive == {"owned": False, "detached": True}, alive
    finally:
        for pid in pids.values():
            try:
                psutil.Process(pid).kill()
            except psutil.Error:
                pass
        for job in jobs:
            k.CloseHandle(job)
