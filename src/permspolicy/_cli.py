"""Command line: show a policy as JSON, check its feature names, or convert its syntax."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from contextlib import suppress
from typing import NoReturn, Protocol, TextIO

from ._attr import build_allow, parse_allow, parse_feature_policy
from ._errors import PermissionsPolicyError
from ._header import build, parse
from ._model import Policy

EXIT_INVALID = 1


class _StreamError(OSError):
    pass


def _write(text: str, stream: TextIO | None, name: str) -> None:
    if stream is None:
        raise _StreamError(name)
    try:
        stream.write(text)
        stream.flush()
    except (OSError, ValueError):
        # A buffered stream may try the same failed write at interpreter shutdown.
        owned = stream is sys.__stdout__ or stream is sys.__stderr__
        if owned:
            with suppress(OSError, ValueError):
                stream.close()
        raise _StreamError(name) from None


def _read_stdin() -> str:
    if sys.stdin is None:
        raise _StreamError("stdin")
    try:
        # Every input byte can reach the policy parser.
        return sys.stdin.buffer.read().decode("latin-1")
    except (OSError, ValueError):
        raise _StreamError("stdin") from None


class _Writer(Protocol):
    def write(self, text: str, /) -> object: ...


class _PlainFormatter(argparse.HelpFormatter):
    def _set_color(self, color: bool) -> None:
        # Python 3.14 otherwise probes stdout even when formatting an error.
        setter = getattr(super(), "_set_color", None)
        if setter is not None:
            setter(False)


class _Parser(argparse.ArgumentParser):
    def print_help(self, file: _Writer | None = None) -> None:
        if file is None:
            _write(self.format_help(), sys.stdout, "stdout")
        else:
            super().print_help(file)

    def error(self, message: str) -> NoReturn:
        with suppress(_StreamError):
            _write(self.format_usage() + "permspolicy: invalid arguments\n", sys.stderr, "stderr")
        self.exit(2)


def _report(policy: Policy, args: argparse.Namespace) -> dict[str, object]:
    features: dict[str, object] = {}
    for name, allowlist in policy.items():
        # Separate fields, so a host named "self" cannot be read as the keyword.
        entry: dict[str, object] = {
            "wildcard": allowlist.wildcard,
            "self": allowlist.includes_self,
            "src": allowlist.includes_src,
            "expressions": list(allowlist.expressions),
        }
        if name in policy.report_to:
            entry["report_to"] = policy.report_to[name]
        if args.origin is not None:
            entry["allows_origin"] = allowlist.allows(
                args.origin, self_origin=args.self_origin, src_origin=args.src_origin
            )
        features[name] = entry
    return {"features": features, "unknown": list(policy.unknown())}


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(
        formatter_class=_PlainFormatter,
        prog="permspolicy",
        description="Read a Permissions-Policy value (or, with --allow or --feature-policy, "
        "the other syntax) from the argument or standard input and print it as JSON, or "
        "convert it. Exit status 1 means an invalid value in --strict mode, a policy the "
        "target syntax cannot hold, or unknown features with --check; 2 a usage error.",
    )
    parser.add_argument("value", nargs="?", help="the value (default: standard input)")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--allow", action="store_true", help="read an iframe allow attribute")
    source.add_argument(
        "--feature-policy", action="store_true", help="read a legacy Feature-Policy value"
    )
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--to-header", action="store_true", help="print a Permissions-Policy")
    target.add_argument("--to-allow", action="store_true", help="print an allow attribute")
    parser.add_argument("--strict", action="store_true", help="reject what the spec ignores")
    parser.add_argument("--check", action="store_true", help="exit 1 on unknown features")
    parser.add_argument("--origin", help="report whether each feature allows this origin")
    parser.add_argument("--self-origin", help="origin of the document holding the policy")
    parser.add_argument("--src-origin", help="origin of the iframe src (with --allow)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line; returns the process exit code."""
    try:
        return _run(argv)
    except _StreamError as error:
        if str(error) != "stderr":
            with suppress(_StreamError):
                _write(f"permspolicy: {error} unavailable\n", sys.stderr, "stderr")
        return EXIT_INVALID


def _run(argv: Sequence[str] | None) -> int:
    args = _parser().parse_args(argv)
    text = args.value if args.value is not None else _read_stdin()
    text = text.strip(" \t\r\n")
    try:
        if args.allow:
            policy = parse_allow(text, strict=args.strict)
        elif args.feature_policy:
            policy = parse_feature_policy(text, strict=args.strict)
        else:
            policy = parse(text, strict=args.strict)
        if args.to_header:
            _write(build(policy) + "\n", sys.stdout, "stdout")
        elif args.to_allow:
            _write(build_allow(policy) + "\n", sys.stdout, "stdout")
        else:
            _write(json.dumps(_report(policy, args), indent=2) + "\n", sys.stdout, "stdout")
    except PermissionsPolicyError as error:
        _write(f"permspolicy: {error}\n", sys.stderr, "stderr")
        return EXIT_INVALID
    if args.check and policy.unknown():
        _write("permspolicy: unknown features\n", sys.stderr, "stderr")
        return EXIT_INVALID
    return 0
