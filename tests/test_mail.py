import base64
import io
import sys
import time

import pytest

from scam_lens import NO_KNOWN_RED_FLAGS, analyze_email
from scam_lens.cli import main


def mail(sender="Alex <alex@example.org>", extra="", body="See you at lunch.", subject="Lunch"):
    return f"From: {sender}\nTo: you@example.net\nSubject: {subject}\n{extra}\n{body}\n".encode("utf-8")


def ids(report):
    return {f.rule_id for f in report.findings}


def weight(report, rule_id):
    return next(f.weight for f in report.findings if f.rule_id == rule_id)


def test_a_plain_email_has_no_red_flags():
    assert analyze_email(mail()).verdict == NO_KNOWN_RED_FLAGS


def test_reply_to_on_another_site_is_a_weak_flag():
    report = analyze_email(mail(extra="Reply-To: desk@helpdesk.example\n"))
    assert weight(report, "reply-to-mismatch") == 1


def test_reply_to_a_free_mail_address_is_stronger():
    report = analyze_email(mail(extra="Reply-To: alex.boss@gmail.com\n"))
    assert weight(report, "reply-to-mismatch") == 2


@pytest.mark.parametrize(
    "sender,reply_to",
    [
        ("a@example.org", "b@mail.example.org"),
        ("a@news.shop.co.uk", "b@shop.co.uk"),
        ("a@gmail.com", "a@gmail.com"),
    ],
)
def test_reply_to_on_the_same_site_is_fine(sender, reply_to):
    assert ids(analyze_email(mail(sender, f"Reply-To: {reply_to}\n"))) == set()


def test_two_companies_under_the_same_country_suffix_differ():
    report = analyze_email(mail("a@one.co.uk", "Reply-To: b@two.co.uk\n"))
    assert "reply-to-mismatch" in ids(report)


@pytest.mark.parametrize(
    "sender",
    [
        '"service@paypal.com" <x@mailer.example>',
        "service@paypal.com <x@mailer.example>",
    ],
)
def test_display_name_that_shows_another_address(sender):
    assert weight(analyze_email(mail(sender)), "sender-name-address") == 3


def test_sender_domain_that_imitates_a_brand_is_flagged_once():
    report = analyze_email(mail("PayPal <help@paypal-secure.example>"))
    assert "sender-lookalike-paypal" in ids(report)
    assert "sender-brand-paypal" not in ids(report)


def test_display_name_claiming_a_brand_from_another_domain():
    report = analyze_email(mail("PayPal Support <x@mailer.example>"))
    assert weight(report, "sender-brand-paypal") == 2


def test_the_brand_s_own_domain_is_not_flagged():
    assert ids(analyze_email(mail("PayPal <service@paypal.com>"))) == set()


def test_encoded_display_name_and_subject_are_decoded():
    name = "=?utf-8?b?" + base64.b64encode("PayPal".encode()).decode() + "?="
    subject = "=?utf-8?q?URGENT?="
    report = analyze_email(mail(f"{name} <x@mailer.example>", subject=subject))
    assert {"sender-brand-paypal", "urgency"} <= ids(report)


def test_base64_body_is_decoded():
    body = base64.b64encode(b"Reply with your OTP.").decode()
    report = analyze_email(mail(extra="Content-Transfer-Encoding: base64\n", body=body))
    assert "credential-request" in ids(report)


def test_html_links_are_read_and_scripts_are_not():
    html = (
        '<html><script>var x = "act now";</script><p>Reply with your <b>O</b>TP.</p>'
        '<a href="http://paypal-secure.example/login">Sign in</a></html>'
    )
    report = analyze_email(mail(extra="Content-Type: text/html; charset=utf-8\n", body=html))
    assert report.links == ["http://paypal-secure.example/login"]
    assert "credential-request" in ids(report) and "urgency" not in ids(report)


def test_attachments_are_not_read():
    body = (
        "--b\nContent-Type: text/plain\n\nHello.\n--b\nContent-Type: text/plain\n"
        "Content-Disposition: attachment; filename=a.txt\n\nReply with your OTP.\n--b--"
    )
    report = analyze_email(mail(extra='Content-Type: multipart/mixed; boundary="b"\n', body=body))
    assert ids(report) == set()


def test_unknown_charset_and_raw_utf8_header_do_not_crash():
    report = analyze_email(mail("Ünal <a@example.org>", "Content-Type: text/plain; charset=nope\n"))
    assert report.verdict == NO_KNOWN_RED_FLAGS


def test_text_without_a_from_header_is_refused():
    with pytest.raises(ValueError):
        analyze_email(b"Your parcel is waiting.")


def test_cli_reads_an_eml_file_with_non_utf8_bytes(tmp_path, capsys):
    path = tmp_path / "m.eml"
    path.write_bytes(
        b"From: PayPal <x@mailer.example>\nContent-Type: text/plain; charset=latin-1\n\nCaf\xe9\n"
    )
    assert main(["--email", "--file", str(path)]) == 1
    assert "sender's name" in capsys.readouterr().out.lower()


def test_cli_reads_piped_and_utf16_email(tmp_path, monkeypatch, capsys):
    data = mail("PayPal <x@mailer.example>")
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data), encoding="cp1252"))
    assert main(["--email"]) == 1
    path = tmp_path / "m16.eml"
    path.write_bytes(data.decode().encode("utf-16"))
    assert main(["--email", "-f", str(path)]) == 1


def test_cli_says_so_when_it_is_not_an_email(capsys):
    assert main(["--email", "just a text"]) == 64
    assert capsys.readouterr().err.startswith("error:")


def test_broken_html_markup_does_not_crash():
    report = analyze_email(mail(extra="Content-Type: text/html\n", body="<![x <p>Reply with your OTP."))
    assert "credential-request" in ids(report)


def test_absurdly_nested_message_is_refused_cleanly():
    nested = "".join(f'Content-Type: multipart/mixed; boundary="b{i}"\n\n--b{i}\n' for i in range(3000))
    with pytest.raises(ValueError):
        analyze_email(("From: a@example.org\n" + nested).encode())


def test_a_huge_sender_header_is_handled_quickly():
    started = time.perf_counter()
    analyze_email(mail("x <a@" + "a-" * 20000 + "!>"))
    assert time.perf_counter() - started < 2


def test_a_long_sender_name_does_not_hide_the_address():
    report = analyze_email(mail('"service@paypal.com ' + "a" * 2100 + '" <x@mailer.example>'))
    assert "sender-name-address" in ids(report)
    assert all(len(f.evidence) <= 80 for f in report.findings)


def test_every_reply_to_address_is_checked():
    report = analyze_email(mail(extra="Reply-To: <b@gmail.com>, <alex@example.org>\n"))
    assert weight(report, "reply-to-mismatch") == 2


def test_control_codes_from_a_message_do_not_reach_the_terminal(tmp_path, capsys):
    path = tmp_path / "m.eml"
    path.write_bytes(b"From: =?utf-8?q?PayPal=1B=5B2J?= <x@mailer.example>\n\nact now\n")
    main(["--email", "--file", str(path)])
    out = capsys.readouterr().out
    assert "PayPal" in out and "\x1b" not in out


def test_a_long_run_of_text_is_analysed_quickly():
    started = time.perf_counter()
    analyze_email(mail(body="a-" * 20000))
    assert time.perf_counter() - started < 3


def test_bare_links_are_still_found_after_punctuation():
    for text in ("go to evil.example.org/a", "see ...evil.example.org/a", "(evil.example.org/a)"):
        assert analyze_email(mail(body=text)).links == ["evil.example.org/a"]
