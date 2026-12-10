"""Exercise the CLI in child processes with independent OS streams."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

OUT_ERROR = b"permspolicy: stdout unavailable"
IN_ERROR = b"permspolicy: stdin unavailable"
CHILD_ENV = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}


def _cmd(unbuffered: bool, *args: str) -> list[str]:
    return [sys.executable, *(["-u"] if unbuffered else []), "-m", "permspolicy", *args]


@pytest.mark.parametrize("unbuffered", [False, True])
@pytest.mark.parametrize("args", [("--help",), ("camera=()",), ("--to-header", "camera=()")])
def test_closed_pipe_returns_one_without_repeating_the_write(
    unbuffered: bool, args: tuple[str, ...]
) -> None:
    reader, writer = os.pipe()
    os.close(reader)
    try:
        result = subprocess.run(
            _cmd(unbuffered, *args),
            stdout=writer,
            stderr=subprocess.PIPE,
            env=CHILD_ENV,
            timeout=10,
        )
    finally:
        os.close(writer)
    assert result.returncode == 1
    assert result.stderr.strip() == OUT_ERROR


@pytest.mark.skipif(sys.platform != "linux", reason="requires POSIX descriptor redirection")
@pytest.mark.parametrize("unbuffered", [False, True])
@pytest.mark.parametrize(
    ("redirect", "args", "expected", "error"),
    [
        ("0<&-", (), 1, IN_ERROR),
        ("0<&-", ("camera=()",), 0, b""),
        ("0<&-", ("--help",), 0, b""),
        ("1>&-", ("--help",), 1, OUT_ERROR),
        ("1>&-", ("camera=()",), 1, OUT_ERROR),
        (">/dev/full", ("--help",), 1, OUT_ERROR),
        (">/dev/full", ("camera=()",), 1, OUT_ERROR),
        ("2>&-", ("--strict", "camera=("), 1, b""),
        ("2>/dev/full", ("--strict", "camera=("), 1, b""),
        ("2>&-", ("--help",), 0, b""),
        ("1>&- 2>&-", ("--help",), 1, b""),
    ],
)
def test_unavailable_descriptors_have_predictable_output(
    redirect: str, args: tuple[str, ...], expected: int, error: bytes, unbuffered: bool
) -> None:
    assert not redirect.startswith(">/dev/full") or Path("/dev/full").exists()
    result = subprocess.run(
        ["sh", "-c", 'exec "$@" ' + redirect, "test", *_cmd(unbuffered, *args)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=CHILD_ENV,
        timeout=10,
    )
    assert result.returncode == expected
    assert result.stderr.strip() == error
    if expected == 1:
        assert result.stdout == b""
    elif args == ("--help",):
        assert result.stdout.startswith(b"usage:")
    else:
        assert b'"camera"' in result.stdout


@pytest.mark.parametrize("unbuffered", [False, True])
def test_bad_argument_is_not_copied_into_diagnostics(unbuffered: bool) -> None:
    result = subprocess.run(
        _cmd(unbuffered, "--fixture-unrecognised"),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=CHILD_ENV,
        timeout=10,
    )
    assert result.returncode == 2
    assert result.stdout == b""
    assert result.stderr.startswith(b"usage:")
    assert result.stderr.splitlines()[-1] == b"permspolicy: invalid arguments"
    assert b"fixture-unrecognised" not in result.stderr
