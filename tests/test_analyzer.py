import io
import json
import sys

import pytest

from scam_lens import (
    LIKELY_SCAM,
    NO_KNOWN_RED_FLAGS,
    SUSPICIOUS,
    analyze,
    list_packs,
    load_pack,
    load_pack_file,
)
from scam_lens.cli import main
from scam_lens.urls import find_urls, host_of


def ids(report):
    return {f.rule_id for f in report.findings}


def test_empty_message_has_no_red_flags():
    report = analyze("")
    assert report.verdict == NO_KNOWN_RED_FLAGS
    assert report.findings == []
    assert report.score == 0


def test_ordinary_message_has_no_red_flags():
    report = analyze("Hey, are we still meeting for lunch at 1pm tomorrow?")
    assert report.verdict == NO_KNOWN_RED_FLAGS


def test_there_is_no_safe_verdict():
    # The tool must never claim a message is safe.
    for text in ["", "hello", "Urgent: send your OTP to http://bit.ly/x"]:
        assert "SAFE" not in analyze(text).verdict.replace("UNSAFE", "").split("_")


def test_legitimate_otp_notice_is_not_flagged():
    report = analyze("Your OTP is 482913. Do not share it with anyone.")
    assert "credential-request" not in ids(report)
    assert report.verdict == NO_KNOWN_RED_FLAGS


def test_never_share_wording_is_not_flagged():
    report = analyze("Never share your PIN or password with anyone, including bank staff.")
    assert "credential-request" not in ids(report)


def test_asking_for_otp_is_high_severity():
    report = analyze("Please reply with your OTP to confirm the payment.")
    assert "credential-request" in ids(report)
    assert report.verdict == SUSPICIOUS or report.verdict == LIKELY_SCAM
    finding = next(f for f in report.findings if f.rule_id == "credential-request")
    assert finding.severity == "high"


def test_prize_message_with_shortener_is_likely_scam():
    report = analyze("Congratulations! You have won a prize. Claim your reward now: http://bit.ly/abc123")
    assert {"prize", "link-shortener"} <= ids(report)
    assert report.verdict == LIKELY_SCAM


def test_lookalike_brand_domain_is_flagged():
    report = analyze("PayPal: your account is suspended. Verify at https://paypal-secure-login.example.com/verify")
    assert "lookalike-paypal" in ids(report)
    assert report.verdict == LIKELY_SCAM


def test_official_brand_domain_is_not_flagged():
    report = analyze("Your PayPal receipt is available at https://www.paypal.com/activity")
    assert not any(i.startswith(("lookalike-", "brand-mismatch-")) for i in ids(report))


def test_brand_mentioned_but_link_elsewhere():
    report = analyze("Your Amazon order has shipped, track it here: https://track-parcels.example.org/id/991")
    assert "brand-mismatch-amazon" in ids(report)


def test_ip_address_link():
    report = analyze("Log in at http://203.0.113.9/bank/login")
    assert "link-ip-address" in ids(report)


def test_userinfo_trick_in_link():
    report = analyze("Open https://mybank.com@evil.example.net/login")
    assert "link-userinfo" in ids(report)
    assert host_of("https://mybank.com@evil.example.net/login") == "evil.example.net"


def test_punycode_link():
    report = analyze("Visit https://xn--pypal-4ve.com/login")
    assert "link-punycode" in ids(report)


def test_each_rule_counts_once():
    once = analyze("Urgent!")
    many = analyze("Urgent! Urgent! Urgent! Act now, immediately!")
    assert once.score == many.score


def test_find_urls_strips_trailing_punctuation_and_dedupes():
    urls = find_urls("See https://example.com/a. Also https://example.com/a, and bit.ly/xyz!")
    assert urls == ["https://example.com/a", "bit.ly/xyz"]


def test_family_impersonation():
    report = analyze("Hi mum, I lost my phone, this is my new number. Can you pay a bill for me?")
    assert "family-impersonation" in ids(report)


def test_bundled_packs_load_and_validate():
    assert {"global", "pk"} <= set(list_packs())
    for name in list_packs():
        pack = load_pack(name)
        assert pack.name == name
        assert all(rule.weight in (1, 2, 3) for rule in pack.rules)


def test_pk_pack_adds_regional_rules():
    text = "Your SIM will be blocked today. Verify with your CNIC now."
    base = analyze(text)
    regional = analyze(text, [load_pack("global"), load_pack("pk")])
    assert "pk-sim-block" in ids(regional)
    assert "pk-sim-block" not in ids(base)


def test_unknown_pack_is_rejected():
    with pytest.raises(ValueError):
        load_pack("does-not-exist")


def test_pack_name_cannot_escape_the_folder():
    with pytest.raises(ValueError):
        load_pack("../secrets")


def test_cli_exit_codes_and_json(capsys):
    assert main(["Lunch at 1pm?"]) == 0
    capsys.readouterr()
    code = main(["--json", "Congratulations you have won! Send your OTP now: http://bit.ly/q"])
    assert code == 2
    data = json.loads(capsys.readouterr().out)
    assert data["verdict"] == LIKELY_SCAM
    assert data["findings"]


def test_cli_reports_bad_pack(capsys):
    assert main(["-p", "nope", "hello"]) == 64
    assert "unknown pack" in capsys.readouterr().err


def both_packs():
    return [load_pack("global"), load_pack("pk")]


@pytest.mark.parametrize(
    "text, regional_rule",
    [
        ("Your wallet has been blocked.", "pk-mobile-wallet"),
        ("Your SIM will be blocked today, call to verify.", "pk-sim-block"),
        ("Lucky draw: you are the winner!", "pk-prize-draw"),
    ],
)
def test_same_clue_from_two_packs_counts_once(text, regional_rule):
    report = analyze(text, both_packs())
    assert [f.rule_id for f in report.findings] == [regional_rule]
    assert report.score == 2
    assert report.verdict == SUSPICIOUS


def test_pack_order_does_not_change_the_score():
    text = "Your wallet has been blocked."
    assert analyze(text, both_packs()[::-1]).score == analyze(text, both_packs()).score


def test_separate_clues_still_add_up():
    report = analyze("Your wallet has been blocked. Send your OTP now.", both_packs())
    assert ids(report) == {"pk-mobile-wallet", "credential-request"}
    assert report.score == 5


def test_heavier_rule_wins_within_a_group(tmp_path):
    pack = {
        "name": "custom",
        "rules": [{"id": "custom-wallet", "title": "t", "weight": 3, "explanation": "e",
                   "group": "account-threat", "patterns": ["wallet"]}],
    }
    path = tmp_path / "custom.json"
    path.write_text(json.dumps(pack), encoding="utf-8")
    for packs in ([load_pack("global"), load_pack_file(str(path))],
                  [load_pack_file(str(path)), load_pack("global")]):
        report = analyze("Your wallet has been blocked.", packs)
        assert [f.rule_id for f in report.findings] == ["custom-wallet"]
        assert report.score == 3


@pytest.mark.parametrize("encoding", ["cp1252", "ascii"])
@pytest.mark.parametrize("extra", [[], ["--json"]])
def test_cli_survives_characters_the_output_cannot_encode(monkeypatch, encoding, extra):
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding=encoding)
    monkeypatch.setattr(sys, "stdout", stream)
    # Cyrillic 'a' inside the host name, plus an emoji outside the basic plane.
    code = main(extra + ["Urgent \U0001F6A8 click here https://pаypal.example.com/login"])
    stream.flush()
    output = raw.getvalue().decode(encoding)
    assert code == 2  # a verdict, not a crash
    assert r"p\u0430ypal.example.com" in output  # printed as a visible escape
    if extra:
        assert json.loads(output)["links"] == ["https://pаypal.example.com/login"]


def test_cli_keeps_readable_characters_when_output_supports_them(capsys):
    main(["Urgent https://pаypal.example.com/login"])
    assert "p\u0430ypal.example.com" in capsys.readouterr().out


@pytest.mark.parametrize("url", ["https://p\u0430ypal.com/login", "https://p\u0430ypal.example.com/x"])
def test_look_alike_letters_in_a_brand_link_are_flagged(url):
    report = analyze(url)
    assert ids(report) == {"lookalike-paypal"}  # one clue, reported once
    assert report.verdict == LIKELY_SCAM


def test_mixed_alphabets_without_a_known_brand_are_flagged():
    report = analyze("https://myb\u0430nk.example.com/login")
    assert ids(report) == {"link-mixed-script"}
    assert report.verdict == SUSPICIOUS


@pytest.mark.parametrize(
    "url",
    [
        "https://\u043f\u0440\u0438\u043c\u0435\u0440.example.com/",  # all Cyrillic label
        "https://m\u00fcnchen.example.com/",  # Latin with an accent
        "https://example.com/p\u0430ge",  # non-Latin only in the path
    ],
)
def test_ordinary_international_links_are_not_flagged(url):
    assert analyze(url).findings == []


@pytest.mark.parametrize(
    "host",
    ["groups.example.org", "startups.example.com", "pickups.example.net",
     "pineapple.example.com", "snapple.example.com"],
)
def test_short_brand_name_inside_an_ordinary_word_is_not_flagged(host):
    assert not any(i.startswith("lookalike-") for i in ids(analyze(f"see https://{host}/x")))


@pytest.mark.parametrize(
    "host, brand",
    [("ups.example.top", "ups"), ("ups-parcel.example.com", "ups"), ("upsdelivery.example.com", "ups"),
     ("myups.example.com", "ups"), ("dhlparcel.example.com", "dhl"), ("appleid.example.com", "apple"),
     ("ups2024.example.com", "ups"), ("securepaypal.example.com", "paypal")],
)
def test_brand_name_used_as_bait_is_still_flagged(host, brand):
    assert f"lookalike-{brand}" in ids(analyze(f"see https://{host}/x"))


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_cli_reads_common_text_file_encodings(tmp_path, capsys, encoding):
    path = tmp_path / "message.txt"
    path.write_text("Send me your OTP code now", encoding=encoding)
    assert main(["--json", "-f", str(path)]) == 2
    assert json.loads(capsys.readouterr().out)["findings"]


@pytest.mark.parametrize("content", [b"Pay \x96 now", None], ids=["not-utf8", "missing"])
def test_cli_reports_an_unreadable_file(tmp_path, capsys, content):
    path = tmp_path / "message.txt"
    if content is not None:
        path.write_bytes(content)
    assert main(["-f", str(path)]) == 64
    assert capsys.readouterr().err.startswith("error: ")


@pytest.mark.parametrize("args", [["-p", "pk"], ["-p", "pk", "-p", "global"], ["-p", "global", "-p", "global"]])
def test_cli_always_applies_the_global_pack_once(capsys, args):
    assert main(["--json", *args, "Send me your OTP code now"]) == 2
    packs = json.loads(capsys.readouterr().out)["packs"]
    assert packs[0] == "global" and len(packs) == len(set(packs))


@pytest.mark.parametrize(
    "host",
    ["amazonia-tours.example.org", "amazonian.example.com", "visit-amazonas.example.net", "amazonite.example.com"],
)
def test_ordinary_word_that_starts_like_a_brand_is_not_flagged(host):
    assert not any(i.startswith("lookalike-") for i in ids(analyze(f"see https://{host}/x")))


@pytest.mark.parametrize(
    "host",
    ["amazon-login.example.com", "amazonprime.example.com", "amazonassist.example.com",
     "amazonia.amazon-pay.example.com"],
)
def test_amazon_bait_is_still_flagged(host):
    assert "lookalike-amazon" in ids(analyze(f"see https://{host}/x"))


def _pipe(monkeypatch, data, encoding="cp1252"):
    """Stand in for a piped stdin on a system whose code page is not UTF-8."""
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(data), encoding=encoding))


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_cli_reads_piped_unicode_whatever_the_code_page(monkeypatch, capsys, encoding):
    _pipe(monkeypatch, "Log in at https://pаypal.example.com/ now".encode(encoding))
    assert main(["--json"]) == 2
    assert "lookalike-paypal" in [f["id"] for f in json.loads(capsys.readouterr().out)["findings"]]


def test_cli_still_reads_piped_code_page_text(monkeypatch, capsys):
    _pipe(monkeypatch, "Café: send me your OTP code now".encode("cp1252"))
    assert main(["--json"]) == 2
    assert "Caf�" not in capsys.readouterr().out


GENUINE = [
    "https://www.paypal.co.uk/x", "https://www.paypal.de", "https://www.paypal.com.au", "https://www.paypalobjects.com/a.png",
    "https://www.amazon.fr/x", "https://www.amazon.co.jp/x", "https://www.amazon.com.br/x",
    "https://login.microsoftonline.com/x", "https://www.microsoft365.com",
    "https://www.google.co.uk/search", "https://www.google.com.pk", "https://accounts.google.de", "https://www.googlemail.com",
    "https://www.dhl.co.uk/track", "https://www.dhl.fr", "https://www.whatsapp.net/x", "https://cdninstagram.com/x",
    "https://www.facebook.net", "https://www.netflix.net",
]
HOSTING = [
    "https://my-bucket.s3.amazonaws.com/f.pdf", "https://s3.us-east-1.amazonaws.com/x",
    "https://lh3.googleusercontent.com/a", "https://fonts.googleapis.com/css",
]
FAKES = [
    "https://paypal.co.uk.evil.example/x", "https://paypal-secure.example/x", "https://amazon-login.example/x",
    "https://amazonaws.com.evil.example/x", "https://googleapis.com.evil.example/x",
    "https://microsoftonline.evil.example/x", "https://google-co-uk.example/x", "https://dhl-parcel.example/x",
]


def imitates(url):
    return {f.rule_id for f in analyze(f"See {url}", [load_pack("global")]).findings} & {
        "lookalike-paypal", "lookalike-amazon", "lookalike-microsoft", "lookalike-google",
        "lookalike-dhl", "lookalike-whatsapp", "lookalike-instagram", "lookalike-facebook", "lookalike-netflix",
    }


@pytest.mark.parametrize("url", GENUINE + HOSTING)
def test_real_addresses_are_not_called_imitations(url):
    assert imitates(url) == set()


@pytest.mark.parametrize("url", FAKES)
def test_fakes_are_still_called_imitations(url):
    assert imitates(url)


def test_a_hosting_link_in_a_message_about_the_brand_is_still_a_mismatch():
    report = analyze("Your Amazon order: https://my-bucket.s3.amazonaws.com/f.pdf", [load_pack("global")])
    assert "brand-mismatch-amazon" in ids(report)
