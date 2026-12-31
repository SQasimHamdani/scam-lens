"""Genuine safety warnings must stay quiet, and the words that excuse them must not excuse a scam. All messages are made up."""
import pytest

from scam_lens import NO_KNOWN_RED_FLAGS, analyze, load_pack

PACKS = [load_pack("global"), load_pack("pk")]


def ids(text):
    return {f.rule_id for f in analyze(text, PACKS).findings}


@pytest.mark.parametrize("text", [
    "Apna PIN ya OTP kisi ko na batayen.",
    "Your OTP is 482913. Kisi ko bhi apna OTP mat batain.",
    "Apna password kisi ko nahi batana. OTP kisi ko na bhejain.",
    "PIN na kisi ko batayen.",
    "Kisi ko mat batao apna PIN.",
    "Kisi ko apna OTP na bhejain, warna raqam ja sakti hai.",
    "Do not install AnyDesk or any app if a caller asks you to.",
    "Never download TeamViewer for a stranger.",
    "Fraud alert: we will never ask you to pay using gift cards.",
    "Never, ever share your OTP with anyone.",
    "Do not tell anyone your PIN.",
    "Apna OTP humein kabhi na batayen.",
])
def test_a_genuine_warning_is_not_flagged(text):
    assert analyze(text, PACKS).verdict == NO_KNOWN_RED_FLAGS, ids(text)


@pytest.mark.parametrize("text,rule", [
    ("Apna OTP bhejain, kisi aur ko na batayen.", "pk-pin-request"),
    ("Apna PIN kisi ko na batayen. Sirf humein apna OTP bhejain.", "pk-pin-request"),
    ("Aap ko OTP nahi mila to hamein code bhejain.", "pk-pin-request"),
    ("OTP bhejo na.", "pk-pin-request"),
    ("Ye OTP kisi ko na batayen, sirf humein bhejain.", "pk-pin-request"),
    ("Do not delay, send the OTP now to confirm.", "credential-request"),
    ("Don't hesitate to share your PIN with our agent.", "credential-request"),
    ("Do not tell anyone, send your PIN to verify.", "credential-request"),
    ("Do not go to the bank, just buy gift cards and send us the photos.", "unusual-payment"),
    ("Do not wait install AnyDesk so we can help you.", "remote-access"),
    ("If you have not installed it yet, then install AnyDesk now.", "remote-access"),
])
def test_excusing_words_do_not_excuse_a_scam(text, rule):
    # a heavier rule of the same group may report it instead (gift cards: boss-gift-cards)
    siblings = {"unusual-payment": {"unusual-payment", "boss-gift-cards"}}.get(rule, {rule})
    assert siblings & ids(text), ids(text)


@pytest.mark.parametrize("text,rule", [
    ("Dear consumer your electricity power will be disconnected tonight at 9.30 pm because your previous month bill "
     "was not update. Please call officer 0300 1234567.", "disconnect-threat"),
    ("Your electricity will be disconnected tonight. Contact 98765 43210 immediately.", "disconnect-threat"),
    ("Mubarak ho! Jeeto show se aap ka 500000 ka inaam nikla hai. Is number par call karein.", "pk-prize-draw"),
    ("I sent Rs 5000 to your number by mistake. Please send it back to 0300 1234567.", "wrong-transfer"),
    ("Ghalti se aap ke number par 2000 rupay chale gaye hain, meharbani kar ke wapas bhej dein.", "pk-wrong-transfer"),
])
def test_common_scams_that_were_missed_are_now_reported(text, rule):
    assert rule in ids(text)


@pytest.mark.parametrize("text", [
    "Power will be disconnected tonight from 1am to 3am for maintenance work in your area.",
    "Your electricity was disconnected last year, call us to hear about our solar offer.",
    "I left my keys with you by mistake, can you bring them back tomorrow?",
    "Ghalti se main aap ki file le gaya tha, kal wapas kar doon ga.",
    "Ghalti se aap ke paise le gaya tha, kal wapas kar doon ga.",
    "Prize bond draw results are out, check which numbers came up on the official site.",
])
def test_ordinary_messages_stay_quiet(text):
    assert analyze(text, PACKS).verdict == NO_KNOWN_RED_FLAGS, ids(text)
