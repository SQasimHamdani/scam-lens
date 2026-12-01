"""Made-up messages, written to look like everyday texts and common scams.

None of them is a real message. They check the verdicts end to end, with both bundled packs.
"""
import pytest

from scam_lens import LIKELY_SCAM, NO_KNOWN_RED_FLAGS, SUSPICIOUS, analyze, load_pack

SCAMS = [
    "Your parcel could not be delivered. Pay a 1.99 redelivery fee at http://ups-redelivery.example.top/pay within 24 hours or it will be returned.",
    "Dear customer, your bank account has been suspended. Verify your details now: http://secure-bank-login.example.xyz",
    "Congratulations! You have won $5,000 in our lucky draw. Reply with your card number to claim your prize.",
    "Hi mum, I lost my phone, this is my new number. Can you send money urgently? I will pay you back.",
    "Your Netflix payment failed. Update your billing details at http://netflix-billing.example.com/update",
    "URGENT: your Apple ID is locked. Confirm your password at https://appleid.example.info/unlock",
    "We noticed unusual activity on your account. Click here to confirm your identity: http://bit.ly/3abcde",
    "This is the police. A warrant has been issued in your name. Pay the fine in gift cards today to avoid arrest.",
    "You have a tax refund of 412.50 waiting. Claim it at https://tax-refund.example.cfd",
    "Final notice: your electricity will be disconnected tonight unless you pay at http://pay-bill.example.top",
    "Your SIM will be blocked in 24 hours. Call 0300-0000000 now to verify your CNIC.",
]

# Weaker evidence: worth a warning, not a firm verdict.
SUSPICIOUS_ONLY = [
    "Job offer: earn $300 per day working from home. No experience needed. Message us on WhatsApp to start.",
]

GENUINE = [
    "Planned maintenance: your electricity will be disconnected on 5 December from 9am to noon.",
    "Your tax refund of 412.50 has been paid into your account.",
    "Please bring your CNIC to the appointment on Friday.",
    "The court hearing is on Monday. Your lawyer will call you before then.",
    "Hey, are we still on for lunch at 1pm tomorrow?",
    "Your verification code is 482913. Do not share this code with anyone.",
    "Your order has shipped and will arrive Thursday. Track it in the app.",
    "Reminder: dentist appointment on Friday at 10:30. Reply C to confirm or call the clinic to reschedule.",
    "Your electricity bill for November is 84.20, due 15 December. You can pay in the app or at any branch.",
    "Thanks for your payment of 25.00 to Green Grocers. Receipt: https://example.com/receipt/8812",
    "Team meeting moved to 3pm. Agenda attached: https://example.com/agenda",
    "Congratulations on the new job! Let's celebrate this weekend.",
    "Your bank statement for November is ready. Log in to the official app to view it.",
    "Follow-ups from today's call: I will send the notes tomorrow https://example.org/notes",
    "Please do not click links in emails asking for your password. Contact us on the number on our website.",
]


def verdict(text):
    return analyze(text, [load_pack("global"), load_pack("pk")]).verdict


@pytest.mark.parametrize("text", SCAMS)
def test_made_up_scam_is_likely_a_scam(text):
    assert verdict(text) == LIKELY_SCAM


@pytest.mark.parametrize("text", SUSPICIOUS_ONLY)
def test_made_up_weak_evidence_is_only_suspicious(text):
    assert verdict(text) == SUSPICIOUS


@pytest.mark.parametrize("text", GENUINE)
def test_made_up_ordinary_message_has_no_red_flags(text):
    assert verdict(text) == NO_KNOWN_RED_FLAGS
