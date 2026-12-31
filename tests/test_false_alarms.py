"""Everyday messages that were flagged, and the scams that must still be flagged next to them. All made up."""
import pytest

from scam_lens import NO_KNOWN_RED_FLAGS, analyze, load_pack

PACKS = [load_pack("global"), load_pack("pk")]


def ids(text):
    return {f.rule_id for f in analyze(text, PACKS).findings}


@pytest.mark.parametrize("text", [
    "Urgent: team meeting moved to 3pm today, please confirm attendance.",
    "Please reply immediately if you cannot make it to lunch.",
    "Final notice: the library book is due on Friday.",
    "The offer expires today, see you at the shop.",
    "Beware of fake calls about lucky draw prizes. We never run lucky draws by phone.",
    "Fraud alert: nobody from the bank will call you about a lottery win.",
    "Warning: fake messages say you have won a lucky draw. Delete them.",
])
def test_everyday_messages_and_warnings_stay_quiet(text):
    assert analyze(text, PACKS).verdict == NO_KNOWN_RED_FLAGS, ids(text)


@pytest.mark.parametrize("text,rule", [
    ("Urgent: your account will be suspended, verify your account now.", "account-threat"),
    ("Act now! You have won a lucky draw prize, claim your prize today.", "prize"),
    ("Immediately send your OTP to confirm.", "credential-request"),
    ("Beware of fakes! Our lucky draw is real, you have won, claim your prize.", "prize"),
    ("Congratulations, you have been selected in the lucky draw. Not fake, pay Rs 500 fee to claim.", "prize"),
])
def test_urgency_still_counts_next_to_a_real_signal_and_warning_words_do_not_excuse_a_prize(text, rule):
    report = analyze(text, PACKS)
    siblings = {"prize": {"prize", "pk-prize-draw", "prize-fee"}}.get(rule, {rule})
    assert siblings & {f.rule_id for f in report.findings}, ids(text)
    assert report.verdict != NO_KNOWN_RED_FLAGS


def test_urgency_is_still_listed_with_another_finding():
    assert {"urgency", "account-threat"} <= ids("Urgent: your account will be suspended, verify your account now.")


def test_an_urgent_but_ordinary_email_stays_quiet():
    from scam_lens.mail import analyze_email
    mail = b"From: Sara <sara@company.example>\r\nSubject: Urgent: meeting moved\r\n\r\nPlease confirm immediately.\r\n"
    assert analyze_email(mail, PACKS).verdict == NO_KNOWN_RED_FLAGS


@pytest.mark.parametrize("text", [
    "Your child has been in an accident, send money to this account immediately for the hospital.",
    "Mum, I was arrested and need bail, please transfer Rs 50000 to this account today.",
    "Aap ke bete ka accident ho gaya hai, hospital ke liye foran paise bhejein is account mein.",
])
def test_emergency_money_requests_are_reported_on_their_own(text):
    report = analyze(text, PACKS)
    assert report.verdict != NO_KNOWN_RED_FLAGS and ids(text) - {"urgency"}, ids(text)


@pytest.mark.parametrize("text", [
    "Dad had an accident but he is fine. Hospital visiting hours are 4 to 6, I will send you the photos.",
    "Emergency exit is on the left. Please send the invoice to the accounts office.",
    "The hospital called, the report is ready. I will transfer the files tonight.",
])
def test_family_news_without_a_money_request_stays_quiet(text):
    assert analyze(text, PACKS).verdict == NO_KNOWN_RED_FLAGS, ids(text)
