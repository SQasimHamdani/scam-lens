import pytest

from scam_lens import NO_KNOWN_RED_FLAGS, analyze, load_pack

PACKS = [load_pack("global"), load_pack("pk")]


def ids(text):
    return {f.rule_id for f in analyze(text, PACKS).findings}


# (message, a rule id that must be reported)
MISSED = [
    ("Dear customer, update your billing: netflix-billing.example.com", "lookalike-netflix"),
    ("Redelivery is needed: usps-redelivery.example.top", "link-abused-tld"),
    ("Your Apple ID has been locked for security reasons. Verify now: appleid-verify.example.xyz", "lookalike-apple"),
    ("Your Netflix subscription has been suspended because of a payment problem.", "account-threat"),
    ("Your Apple ID has been locked. Please act.", "account-threat"),
    ("I am a prince and need your help to transfer $10 million. You will receive 30% for your help.", "advance-fee"),
    ("I am a soldier overseas and need help with an inheritance of funds.", "advance-fee"),
    ("My late husband left an inheritance and I need a beneficiary to release the funds.", "advance-fee"),
    ("Send 0.5 BTC to the wallet below and I will return 2 BTC to you, guaranteed.", "crypto-doubling"),
    ("Deposit 100 USDT and we will double it within a day.", "crypto-doubling"),
    ("You are eligible for a government refund of $850. Provide your card details to receive it.", "credential-request"),
    ("Please enter your card number and CVV to confirm.", "credential-request"),
    ("Invest now: guaranteed 20% weekly profit, limited slots.", "too-good"),
    ("Earn 5% daily profit on every deposit.", "too-good"),
    ("Pay the tax today with iTunes cards or face arrest.", "legal-threat"),
    ("Hi, this is Amazon Support. We noticed a suspicious charge of $499. Call 1-800-555-0100 to cancel it now.", "callback-charge"),
    ("Your TeamViewer code is needed so our technician can fix the virus on your computer.", "remote-access"),
    ("We must remove the virus on your computer today.", "tech-support"),
    ("USPS: Your package could not be delivered due to an incorrect address.", "parcel-fee"),
]


@pytest.mark.parametrize("text,rule", MISSED)
def test_common_scams_that_were_missed_are_now_reported(text, rule):
    assert rule in ids(text)


# Ordinary messages that must stay quiet.
HARMLESS = [
    "Your verification code is 482913. It expires in 10 minutes. Do not share it with anyone.",
    "Never share your card details with anyone, including bank staff.",
    "Your bank will never ask for your PIN or CVV. Stay safe online.",
    "Lucky draw winners will be announced on our official page on Sunday.",
    "Your Amazon package was delivered. View your order at https://www.amazon.com/orders",
    "Email me at john@example.com or visit example.org/help for details.",
    "Please see the notes in readme.md and the file report.pdf. Thanks.Bye",
    "Antivirus scan complete: no malware found on your computer.",
    "Your subscription was renewed successfully. Receipt attached.",
    "My grandfather's estate was settled and the family is meeting on Sunday.",
    "I'll call you later to cancel the dinner booking if needed.",
    "Dear customer, Rs 5,000 has been received in your account via Raast from Ali.",
    "Meeting notes: visit docs.example.com for the agenda. See e.g. the second item.",
]


@pytest.mark.parametrize("text", HARMLESS)
def test_harmless_messages_stay_quiet(text):
    assert analyze(text, PACKS).verdict == NO_KNOWN_RED_FLAGS


MISSED_PK = [
    ("Aap ka JazzCash account band ho jaye ga. Foran apna PIN bhej dein 0300-1234567 par.", "pk-pin-request"),
    ("Apna OTP batao warna account block ho jaye ga.", "pk-pin-request"),
    ("Earn Rs. 5000 daily from home, just message us to join.", "too-good"),
    ("Earn PKR 3,000 per day with simple online tasks.", "too-good"),
]


@pytest.mark.parametrize("text,rule", MISSED_PK)
def test_roman_urdu_pin_request_and_rupee_earnings_are_reported(text, rule):
    assert rule in ids(text)


@pytest.mark.parametrize("text", [
    "Aap ka PIN kabhi kisi se share na karein.",
    "Your OTP is 482913. Do not share it with anyone.",
    "Earn rewards points on every purchase at our store.",
])
def test_benign_look_alikes_stay_clean(text):
    assert not ids(text) & {"pk-pin-request", "too-good"}
