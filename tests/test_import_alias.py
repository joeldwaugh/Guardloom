"""Compatibility imports: guardloom.*, thread_loom.*, and thread_lure.*."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"


def _env():
    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def test_import_guardloom_submodule():
    import guardloom.cli as cli

    assert cli.__name__ in {"guardloom.cli", "thread_loom.cli"}
    assert hasattr(cli, "main")


def test_from_guardloom_import_sub():
    from guardloom import cli

    assert hasattr(cli, "main")


def test_from_guardloom_sub_import_name():
    from guardloom.cli import main

    assert callable(main)


def test_subpackage_aliases_including_nested():
    import guardloom.lurethread.grader as old_grader
    import thread_loom.lurethread.grader as new_grader
    import thread_lure.grader as lure_grader
    from guardloom.bypass import detector
    from guardloom.outpace import pin

    assert old_grader is new_grader
    assert lure_grader is new_grader
    assert pin is __import__("thread_loom.outpace.pin", fromlist=["pin"])
    assert detector is __import__("thread_loom.bypass.detector", fromlist=["detector"])


def test_identity_guardloom_x_is_thread_loom_x():
    import guardloom
    import guardloom.cli
    import guardloom.lurethread
    import guardloom.outpace
    import thread_loom
    import thread_loom.cli
    import thread_loom.lurethread
    import thread_loom.outpace
    import thread_lure

    assert guardloom.cli is thread_loom.cli
    assert guardloom.lurethread is thread_loom.lurethread
    assert guardloom.outpace is thread_loom.outpace
    assert thread_lure.grader is thread_loom.lurethread.grader
    assert guardloom.cli.main is thread_loom.cli.main


def test_python_m_guardloom():
    proc = subprocess.run(
        [sys.executable, "-m", "guardloom", "--help"],
        capture_output=True,
        text=True,
        env=_env(),
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "bypass" in proc.stdout or "bypass" in proc.stderr


def test_python_m_thread_loom():
    proc = subprocess.run(
        [sys.executable, "-m", "thread_loom", "--help"],
        capture_output=True,
        text=True,
        env=_env(),
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "bypass" in proc.stdout or "bypass" in proc.stderr
