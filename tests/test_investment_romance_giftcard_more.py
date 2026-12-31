"""Twelve more missed scam families found by a second probe of made-up messages, each with genuine look-alikes
that must stay quiet. All made up."""
import pytest

from scam_lens import LIKELY_SCAM, NO_KNOWN_RED_FLAGS, analyze, load_pack

PACKS = [load_pack("global"), load_pack("pk")]


def ids(text):
    return {f.rule_id for f in analyze(text, PACKS).findings}


def assert_reported(rule_id, text):
    assert rule_id in ids(text), ids(text)


def assert_likely(text):
    assert analyze(text, PACKS).verdict == LIKELY_SCAM, (analyze(text, PACKS).verdict, ids(text))


def assert_quiet(text):
    assert analyze(text, PACKS).verdict == NO_KNOWN_RED_FLAGS, ids(text)


@pytest.mark.parametrize("text", [
    "I have been making great profits on this trading platform, my uncle is an analyst. Start with just $250 and withdraw anytime, I will guide you.",
    "Join our WhatsApp investment group. Our analyst gives daily stock tips with 90 percent accuracy. Deposit Rs 50,000 to get VIP signals today.",
    "I have a guaranteed investment plan: put in Rs 100,000 and get Rs 150,000 back in 15 days. Limited slots, only for my close friends.",
    "Mere dost ne mujhe ek app batayi hai jis se roz 3000 kamaye jate hain. Pehle Rs 1000 laga kar dekho, mein ne khud 20000 nikale hain.",
    "Hi, sorry wrong number! You seem nice though. I am a trader and I make good money every week on crypto, I can show you how, it is easy.",
])
def test_investment_pitches_that_promise_steady_profit(text):
    assert_likely(text)


@pytest.mark.parametrize("text", [
    "I read about index funds, thinking of putting a little into one every month. Want to look at it together this weekend?",
    "My brother lost money in crypto last year, so be careful before you start with any platform.",
    "I am a trader at the stock exchange and the hours are long. Dinner on Saturday?",
    "You could start with just Rs 500 a month in a savings account. Ask your bank which one suits you.",
    "Sorry, wrong number! I was trying to reach my sister.",
])
def test_ordinary_money_and_wrong_number_messages_stay_quiet(text):
    assert_quiet(text)


@pytest.mark.parametrize("text", [
    "My name is Sarah, I am a nurse deployed overseas. I have fallen for you. I need $400 for my leave papers so we can finally meet.",
    "I am falling for you, my dear. I am stuck at customs and need $900 for the clearance so we can meet next week.",
])
def test_romance_story_followed_by_a_money_request(text):
    assert_reported("romance-money", text)


@pytest.mark.parametrize("text", [
    "I love you mum. I need Rs 500 for the bus fare tomorrow.",
    "I have fallen for this city. I need $400 of paint for the flat.",
    "My love, I booked my flight tickets myself so we can meet in Lahore. See you soon.",
])
def test_affection_and_money_in_one_message_stay_quiet(text):
    assert_quiet(text)


def test_boss_who_cannot_talk_wants_gift_card_codes():
    text = "This is the CEO. I am in a meeting and cannot talk. Buy 4 Apple gift cards of $200 for a client and send me the photos of the codes, I will reimburse you."
    assert_reported("boss-gift-cards", text)
    assert_likely(text)


@pytest.mark.parametrize("text", [
    "Hello, I am your grandson, I got in an accident and I am in jail, please do not tell mom and dad, send $2,000 for the bail today.",
    "Grandma it is me, I was arrested after a crash. Please send $1,500 to this account for bail and do not tell anyone.",
])
def test_grandchild_in_trouble_asks_for_dollars(text):
    assert_likely(text)


@pytest.mark.parametrize("text", [
    "Grandma, I got in a small accident but I am fine, the car is at the garage. Will call you tonight.",
    "Dad, the accident was minor. No money needed, insurance is sorting it out.",
])
def test_calm_accident_news_stays_quiet(text):
    assert_quiet(text)


@pytest.mark.parametrize("text", [
    "Dear user your Windows is infected with 5 viruses. Call Microsoft support now at 1-877-555-0100 and do not turn off your computer.",
    "WARNING: 3 viruses found on your laptop. Call Apple support immediately and do not shut down your laptop.",
])
def test_fake_virus_alerts_with_a_support_number(text):
    assert_reported("fake-virus-alert", text)
    assert_likely(text)


@pytest.mark.parametrize("text", [
    "Your antivirus scan finished. 0 threats found. The next scan is scheduled for Sunday.",
    "Do not turn off your computer while updates are installing.",
    "If you need help with your account, contact Microsoft support from the account page.",
])
def test_ordinary_security_and_update_notices_stay_quiet(text):
    assert_quiet(text)


def test_press_one_to_cancel_a_payment_you_did_not_make():
    text = "Amazon: a payment of $899 for an iPhone was made from your account. If this was not you press 1 to cancel the order."
    assert_reported("press-to-cancel", text)
    assert_likely(text)


@pytest.mark.parametrize("text", [
    "Your Amazon order of an iPhone case was placed. If this was not you, change your password in the app.",
    "Reply STOP to unsubscribe from these messages.",
])
def test_ordinary_order_notices_stay_quiet(text):
    assert_quiet(text)


def test_is_this_you_in_a_video_with_a_link():
    text = "Is this you in this video? lol you look so different http://vid-share-now.xyz/watch?v=88213"
    assert_reported("is-this-you-lure", text)
    assert_likely(text)


def test_is_this_you_without_a_link_stays_quiet():
    assert_quiet("Is this you in the photo from the wedding? Looking good!")


@pytest.mark.parametrize("text", [
    "BISP Ehsaas Kafalat: you are eligible for Rs 25,000 emergency aid. Send your CNIC number and the code you receive to claim it.",
    "Benazir Kafaalat: claim your Rs 12,000 now, send your CNIC at the link.",
])
def test_aid_programme_claims_with_alternative_spellings(text):
    assert_reported("pk-relief-payment", text)
    assert_likely(text)


@pytest.mark.parametrize("text", [
    "Jeeto Pakistan lucky draw: your number won a Honda 125 motorbike. Call 0300-5550142 and pay Rs 8,000 registration to get it delivered.",
    "Congratulations! You won Rs 1,000,000 in the Telenor anniversary draw. Send Rs 3,000 through Easypaisa to receive your prize.",
])
def test_prize_that_needs_a_fee_first(text):
    assert_reported("prize-fee", text)
    assert_likely(text)


@pytest.mark.parametrize("text", [
    "Congratulations on winning the school quiz! Your Rs 500 prize will be given at assembly.",
    "You won the auction. Pay Rs 3,000 to the seller to receive the item.",
    "Beware: fake lucky draw calls ask you to send Rs 3,000 to receive a prize. Never pay.",
])
def test_genuine_wins_and_prize_warnings_stay_quiet(text):
    assert_quiet(text)


def test_hiring_message_that_wants_money_for_a_kit_first():
    text = "We are hiring data entry staff. No experience needed. You earn Rs 5,000 daily. Pay Rs 2,500 for the training kit and ID card first."
    assert_reported("fee-for-offer", text)
    assert_likely(text)


def test_company_that_gives_you_a_kit_stays_quiet():
    assert_quiet("Welcome aboard! On your first day we will give you a training kit and your ID card.")


def test_pending_challan_to_pay_at_a_link_soon():
    text = "Sir, kindly pay the pending traffic e-challan of Rs 3,500 at the link within 24 hours to avoid license cancellation: pk-echallan.cfd/pay"
    assert_reported("pk-fake-challan", text)
    assert_likely(text)


@pytest.mark.parametrize("text", [
    "Your e-challan of Rs 1,500 was issued for 12 May. Pay at any bank branch, 1Bill or the official app before the due date.",
    "Challan paid. Thank you. Your vehicle record is clear.",
])
def test_ordinary_challan_notices_stay_quiet(text):
    assert_quiet(text)


def test_lost_phone_new_number_then_pay_my_bill():
    text = "Hey it's me. Lost my phone, this is my new number. Can you pay my electricity bill, I will send you the money tomorrow? Rs 14,000."
    assert_likely(text)
    assert_reported("new-number-money", text)


@pytest.mark.parametrize("text", [
    "Hi, I got a new number, please save it. Send me the rent receipt when you can.",
    "This is my new number. Let us meet for lunch on Friday.",
])
def test_plain_new_number_messages_stay_quiet(text):
    assert_quiet(text)


BENIGN_PROBE = [
    "Hi, this is Dr Khan's clinic. Your appointment is tomorrow at 4 pm. Please bring your previous reports.",
    "Your Meezan Bank statement for November is ready. Never share your PIN or OTP with anyone, including bank staff.",
    "Happy birthday Ahmed! Dinner at 8 on Saturday, I booked the table, bring your cousin along.",
    "Your Careem ride is arriving in 3 minutes. The driver is Imran in a white Corolla, plate ABC-123.",
    "Reminder from school: parent-teacher meeting on Friday at 10 am. Fee challan for December is attached to the portal.",
    "Salaam, I wanted to ask about the apartment you listed. Can I come see it on Sunday afternoon?",
    "Your package from Daraz was delivered. Rate your experience in the Daraz app.",
    "I put 20k into the committee this month, it is your turn to collect next. Send me the account number you want it in.",
    "Your PTCL bill for Rs 2,850 is due on the 15th. You can pay it through your bank app or any branch.",
    "The meeting got moved to 3 pm. Please send me the draft before then, I will review on the train.",
    "Your OTP is 482913. It is valid for 5 minutes. Do not share it with anyone.",
    "Bhai kal ka match dekha? Kohli ne kamal kar diya. Chalo sunday ko dekhte hain saath mein.",
    "Congratulations on the new job! Let us celebrate on Friday, my treat.",
    "Your electricity bill for December is Rs 11,420. Last date 18 Dec. Pay via the K-Electric app or any bank branch.",
]


@pytest.mark.parametrize("text", BENIGN_PROBE)
def test_genuine_messages_from_the_second_probe_stay_quiet(text):
    assert_quiet(text)
