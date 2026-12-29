"""The browser engine (site/scamlens.js) must give the same answers as the Python engine."""
import ast
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from scam_lens import analyze, load_pack

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")
PACK_NAMES = ["global", "pk"]


def _test_messages():
    """Every longish string literal in the test-suite: real messages and plenty of other text."""
    found = set()
    for path in sorted((ROOT / "tests").glob("test_*.py")):
        if path.name == Path(__file__).name:
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) >= 12:
                found.add(node.value)
    return sorted(found)


EXTRA = [
    "Urgent!! Your account will be blocked, verify at http://bit.ly/abc123 now",
    "Click https://paypa1-secure.top/login or visit www.example.com/a?u=http://evil.example",
    "Go to http://trusted.com@evil.example/login and enter your PIN",
    "Visit http://192.168.4.7/pay and http://[2001:db8::1]/x for your refund",
    "Open http://xn--pypal-4ve.com/ or http://\u0440\u0430ypal.com/ now",
    "Win a lucky draw! \U0001F381\U0001F381 Do not share your OTP with anyone, but send your PIN to 0300-1234567",
    "Aapka account block ho jayega, abhi KYC update karein: easypaisa-kyc.xyz",
    "Dear customer your Amazon order is held, pay at amazonaws.com.example.org",
    "readme.md e.g. person@example.com www.google.com/ amazon.com\n",
]


def _cases():
    base = _test_messages() + EXTRA
    cases = list(base)
    cases += ["\U0001F381 " + text for text in base]
    cases += [text.upper() for text in base]
    cases += [text + "\n" for text in base]
    return cases


def _python_view(text):
    report = analyze(text, [load_pack(name) for name in PACK_NAMES])
    return {
        "verdict": report.verdict,
        "score": report.score,
        "findings": [[f.rule_id, f.weight, f.evidence] for f in report.findings],
        "links": report.links,
    }


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_the_browser_engine_agrees_with_the_python_engine(tmp_path):
    cases = _cases()
    assert len(cases) > 400
    source = tmp_path / "cases.json"
    source.write_text(json.dumps(cases), encoding="utf-8")
    done = subprocess.run(
        [NODE, str(ROOT / "tools" / "parity.js"), str(source), ",".join(PACK_NAMES)],
        capture_output=True, text=True, encoding="utf-8", timeout=120,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    answers = json.loads(done.stdout)
    assert len(answers) == len(cases)
    different = [(text, _python_view(text), got) for text, got in zip(cases, answers) if _python_view(text) != got]
    assert not different, f"{len(different)} of {len(cases)} differ; first: {different[0]}"


def test_the_generated_packs_file_is_up_to_date():
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        import build_site
    finally:
        sys.path.remove(str(ROOT / "tools"))
    assert (ROOT / "site" / "packs.js").read_text(encoding="utf-8") == build_site.render(), (
        "site/packs.js is out of date: run  python tools/build_site.py"
    )
