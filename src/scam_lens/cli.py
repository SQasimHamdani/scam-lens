"""Command-line interface for scam-lens."""

from __future__ import annotations

import argparse
import codecs
import json
import re
import sys
from typing import List, Optional

from . import __version__
from .analyzer import LIKELY_SCAM, NO_KNOWN_RED_FLAGS, SUSPICIOUS, Report, analyze
from .mail import analyze_email
from .rules import list_packs, load_pack, load_pack_file

_LABEL = {
    NO_KNOWN_RED_FLAGS: "NO KNOWN RED FLAGS (this does not mean it is safe)",
    SUSPICIOUS: "SUSPICIOUS",
    LIKELY_SCAM: "LIKELY A SCAM",
}
# Terminal control codes and text-direction overrides that a message could use to disguise the report.
_UNPRINTABLE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
_EXIT = {NO_KNOWN_RED_FLAGS: 0, SUSPICIOUS: 1, LIKELY_SCAM: 2}


def format_report(report: Report) -> str:
    lines = [f"Verdict: {_LABEL[report.verdict]}  (score {report.score})", ""]
    if report.findings:
        lines.append("Red flags found:")
        for f in report.findings:
            lines.append(f"  [{f.severity}] {f.title}")
            if f.evidence:
                lines.append(f"      matched: {f.evidence}")
            lines.append(f"      why it matters: {f.explanation}")
        lines.append("")
    else:
        lines += ["No known red flags were found in this message.", ""]
    if report.links:
        lines.append("Links in the message (do not open them to 'check'):")
        lines += [f"  - {u}" for u in report.links]
        lines.append("")
    lines.append(f"Rule packs used: {', '.join(report.packs)}")
    lines.append(report.disclaimer)
    return _UNPRINTABLE.sub("?", "\n".join(lines))


def _can_encode(text: str, encoding: str) -> bool:
    try:
        text.encode(encoding)
        return True
    except UnicodeEncodeError:
        return False


def _render(report: Report, as_json: bool) -> str:
    """The report as text that is guaranteed to be printable on the current output."""
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    if as_json:
        out = json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
        # JSON has its own escapes, so the output stays valid and loses nothing.
        return out if _can_encode(out, encoding) else json.dumps(report.to_dict(), indent=2)
    return format_report(report).encode(encoding, "backslashreplace").decode(encoding)


def _read_message(path: str) -> str:
    """Read a message file: UTF-8, or UTF-16 when it starts with a byte order mark."""
    with open(path, "rb") as fh:
        data = fh.read()
    utf16 = data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
    return data.decode("utf-16" if utf16 else "utf-8-sig")


def _read_email(args) -> bytes:
    """The email as bytes, so each part can be decoded with its own character set."""
    if args.file:
        with open(args.file, "rb") as fh:
            data = fh.read()
    elif args.text is not None:
        return args.text.encode("utf-8", "replace")
    else:
        raw = getattr(sys.stdin, "buffer", None)
        data = raw.read() if raw else sys.stdin.read().encode("utf-8", "replace")
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        data = data.decode("utf-16", "replace").encode("utf-8")
    return data


def _read_stdin() -> str:
    """Piped text: UTF-8 or marked UTF-16 first, otherwise the system's own encoding."""
    raw = getattr(sys.stdin, "buffer", None)
    if raw is None:
        return sys.stdin.read()
    data = raw.read()
    try:
        utf16 = data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
        return data.decode("utf-16" if utf16 else "utf-8-sig")
    except UnicodeDecodeError:
        return data.decode(sys.stdin.encoding or "utf-8", "replace")


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="scam-lens",
        description="Explain, offline, why a message might be a scam. Nothing is sent over the network.",
    )
    p.add_argument("text", nargs="?", help="the message text (or use --file, or pipe it in on stdin)")
    p.add_argument("-f", "--file", help="read the message from a UTF-8 or UTF-16 text file")
    p.add_argument("--email", action="store_true",
                   help="the input is a raw email with headers (for example a saved .eml file)")
    p.add_argument("-p", "--pack", action="append", default=[], metavar="NAME",
                   help="rule pack to add to the global one; repeat to add several")
    p.add_argument("--pack-file", action="append", default=[], metavar="PATH",
                   help="load an extra rule pack from a JSON file")
    p.add_argument("--list-packs", action="store_true", help="list bundled rule packs and exit")
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    p.add_argument("--version", action="version", version=f"scam-lens {__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.list_packs:
        for name in list_packs():
            print(f"{name}: {load_pack(name).description}")
        return 0

    if args.file is None and args.text is None and sys.stdin.isatty():
        _build_parser().print_usage(sys.stderr)
        print("error: provide message text, --file, or pipe text on stdin", file=sys.stderr)
        return 64

    try:
        if args.email:
            message = _read_email(args)
        elif args.file:
            message = _read_message(args.file)
        else:
            message = args.text if args.text is not None else _read_stdin()
    except UnicodeDecodeError:
        print(f"error: {args.file} is not UTF-8 or UTF-16 text; save it as UTF-8 and try again", file=sys.stderr)
        return 64
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 64

    try:
        # The worldwide rules always apply; -p adds to them.
        packs = [load_pack(n) for n in dict.fromkeys(["global", *args.pack])]
        packs += [load_pack_file(path) for path in args.pack_file]
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 64

    try:
        report = (analyze_email if args.email else analyze)(message, packs)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 64
    print(_render(report, args.json))
    return _EXIT[report.verdict]


if __name__ == "__main__":
    raise SystemExit(main())
