"""Four more missed scam families, each with genuine look-alike messages that must stay quiet. All made up."""
import pytest

from scam_lens import NO_KNOWN_RED_FLAGS, analyze, load_pack

PACKS = [load_pack("global"), load_pack("pk")]


def ids(text):
    return {f.rule_id for f in analyze(text, PACKS).findings}


@pytest.mark.parametrize("text", [
    "Binance support: withdrawal of 0.5 BTC pending. Confirm your seed phrase to cancel it.",
    "Your wallet is out of sync. Enter your 12-word recovery phrase to restore it.",
    "Verify your wallet: submit your secret recovery phrase at wallet-verify.example.org",
    "Please share your private key so our team can recover your funds.",
])
def test_seed_phrase_requests_are_reported(text):
    assert "seed-phrase" in ids(text), ids(text)


@pytest.mark.parametrize("text", [
    "Never share your seed phrase with anyone. Our support will never ask for it.",
    "We will never ask for your recovery phrase or private key.",
    "Write your seed phrase on paper and keep it offline.",
    "Do not enter your recovery phrase on any website.",
])
def test_seed_phrase_warnings_stay_quiet(text):
    assert analyze(text, PACKS).verdict == NO_KNOWN_RED_FLAGS, ids(text)


@pytest.mark.parametrize("text", [
    "Investment opportunity: deposit Rs 50000 and receive Rs 150000 in 7 days, 100 percent safe.",
    "Invest $500 today and get $1500 back in 3 days.",
    "Our trading bot is 100% risk-free.",
])
def test_quick_multiplying_investments_are_reported(text):
    assert "too-good" in ids(text), ids(text)


@pytest.mark.parametrize("text", [
    "Fixed deposit: invest Rs 100000 and receive your profit at maturity in 12 months.",
    "Deposit Rs 5000 as booking money and receive your tickets in 3 days.",
    "Please deposit Rs 2000 with the school office and collect the receipt in 2 days.",
])
def test_ordinary_deposits_stay_quiet(text):
    assert analyze(text, PACKS).verdict == NO_KNOWN_RED_FLAGS, ids(text)


@pytest.mark.parametrize("text", [
    "HR here. We reviewed your CV and offer you a remote job. Contact our manager on WhatsApp +44 7700 900123 to start today.",
    "We found your profile on a job site. Message our HR on Telegram to begin work.",
])
def test_unsolicited_whatsapp_job_offers_are_reported(text):
    assert "recruiter-chat-app" in ids(text), ids(text)


@pytest.mark.parametrize("text", [
    "Thanks for applying. Our HR team will contact you from our office number to schedule an interview.",
    "We reviewed your CV and would like to invite you to an interview at our office on Monday.",
    "Join our team WhatsApp group for the match on Friday.",
])
def test_ordinary_hiring_messages_stay_quiet(text):
    assert analyze(text, PACKS).verdict == NO_KNOWN_RED_FLAGS, ids(text)


@pytest.mark.parametrize("text", [
    "Your Amazon order of iPhone 15 for $999 has been placed. If this was not you, call 1-800-555-0101 immediately.",
    "A payment of $499 was made from your account. If you did not authorise it, call +1 888 555 0100 now.",
])
def test_fake_order_alerts_that_say_call_are_reported(text):
    assert "callback-charge" in ids(text), ids(text)


@pytest.mark.parametrize("text", [
    "Your order has shipped. If you have any questions, call our support line on Monday.",
    "If this wasn't you, change your password in the app settings.",
    "Your parcel arrives tomorrow. If you will be out, call the courier office to reschedule.",
])
def test_ordinary_order_messages_stay_quiet(text):
    assert analyze(text, PACKS).verdict == NO_KNOWN_RED_FLAGS, ids(text)


@pytest.mark.parametrize("text", [
    "Try it risk-free for 30 days, money-back guaranteed.",
    "100% guaranteed authentic leather, with receipt.",
    "Our fund invests in government bonds; past returns are not guaranteed.",
])
def test_ordinary_sales_language_stays_quiet(text):
    assert analyze(text, PACKS).verdict == NO_KNOWN_RED_FLAGS, ids(text)
