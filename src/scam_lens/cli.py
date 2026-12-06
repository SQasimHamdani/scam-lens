"""Command-line interface for scam-lens."""

from __future__ import annotations

import argparse
import codecs
import json
import sys
from typing import List, Optional

from . import __version__
from .analyzer import LIKELY_SCAM, NO_KNOWN_RED_FLAGS, SUSPICIOUS, Report, analyze
from .rules import list_packs, load_pack, load_pack_file

_LABEL = {
    NO_KNOWN_RED_FLAGS: "NO KNOWN RED FLAGS (this does not mean it is safe)",
    SUSPICIOUS: "SUSPICIOUS",
    LIKELY_SCAM: "LIKELY A SCAM",
}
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
    return "\n".join(lines)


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

    if args.file:
        try:
            text = _read_message(args.file)
        except UnicodeDecodeError:
            print(f"error: {args.file} is not UTF-8 or UTF-16 text; save it as UTF-8 and try again", file=sys.stderr)
            return 64
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 64
    elif args.text is not None:
        text = args.text
    elif not sys.stdin.isatty():
        text = _read_stdin()
    else:
        _build_parser().print_usage(sys.stderr)
        print("error: provide message text, --file, or pipe text on stdin", file=sys.stderr)
        return 64

    try:
        # The worldwide rules always apply; -p adds to them.
        packs = [load_pack(n) for n in dict.fromkeys(["global", *args.pack])]
        packs += [load_pack_file(path) for path in args.pack_file]
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 64

    report = analyze(text, packs)
    print(_render(report, args.json))
    return _EXIT[report.verdict]


if __name__ == "__main__":
    raise SystemExit(main())
