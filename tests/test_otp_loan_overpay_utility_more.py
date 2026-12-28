"""Nine more missed scam families, each with genuine look-alike messages that must stay quiet. All made up."""
import pytest

from scam_lens import LIKELY_SCAM, NO_KNOWN_RED_FLAGS, analyze, load_pack

PACKS = [load_pack("global"), load_pack("pk")]


def ids(text):
    return {f.rule_id for f in analyze(text, PACKS).findings}


def assert_reported(rule_id, text):
    assert rule_id in ids(text), ids(text)


def assert_quiet(text):
    assert analyze(text, PACKS).verdict == NO_KNOWN_RED_FLAGS, ids(text)


@pytest.mark.parametrize("text", [
    "I am calling from your bank. We sent a code to your phone, please read it out to me so I can cancel the fraud transaction.",
    "Madam, a verification code has been sent to your mobile number. Tell it to me to verify your identity.",
    "We just texted you a code on your number. Please read it back to me to confirm it is you.",
])
def test_asking_you_to_read_out_a_code_that_was_sent(text):
    assert_reported("credential-request", text)


@pytest.mark.parametrize("text", [
    "We sent a code to your phone. Enter it in the app to sign in.",
    "A verification code has been sent to your mobile number. Do not share it with anyone.",
    "Our agent will never ask you to read out the code we sent to your phone.",
    "We sent a code to your phone, tell us if it does not arrive.",
])
def test_sent_code_notices_stay_quiet(text):
    assert_quiet(text)


@pytest.mark.parametrize("text", [
    "Your loan of Rs 8000 is overdue. Pay today or we will message all your contacts and tell them you are a defaulter.",
    "Last warning: repay now, otherwise we will send your photo to all your contacts and family as a fraud.",
    "We will inform your friends and relatives that you are a defaulter if the loan is not repaid today.",
])
def test_loan_app_threats_to_shame_you_to_your_contacts(text):
    assert_reported("loan-shaming", text)


@pytest.mark.parametrize("text", [
    "Our team will message all your contacts about the wedding venue change.",
    "Please repay your loan instalment of Rs 4,000 by the 10th via the official app. Late fee applies.",
    "Repay your loan on time so we do not have to contact your guarantor.",
    "Dear customer, we will inform your friends and family that you referred them once you receive your referral reward.",
])
def test_ordinary_loan_and_contact_messages_stay_quiet(text):
    assert_quiet(text)


@pytest.mark.parametrize("text", [
    "I will pay your asking price plus extra for delivery. Send me your bank details and I will send a cheque of Rs 150,000, you refund me the extra.",
    "Payment sent by mistake for 2,000 dollars instead of 1,200, you can send back the difference after the cheque clears.",
])
def test_cheque_overpayment_with_a_refund_of_the_extra(text):
    assert_reported("overpayment", text)


@pytest.mark.parametrize("text", [
    "We refunded the extra amount charged by mistake. It will reach your account in 3 days.",
    "If you overpay, the company will return the excess within 7 working days.",
    "Please deposit the cheque at your bank; it clears in two working days.",
    "You can return the extra item within 14 days for a full refund.",
])
def test_ordinary_refund_messages_stay_quiet(text):
    assert_quiet(text)


@pytest.mark.parametrize("text", [
    "Congratulations, you are selected for a job in Dubai, salary AED 3000. Pay Rs 50,000 visa processing fee to confirm your offer.",
    "You have been selected for a scholarship of Rs 200,000. Pay Rs 5,000 registration fee to receive your award.",
    "Your appointment letter is ready. Deposit Rs 12,000 as security fee to confirm your job and receive the joining letter.",
])
def test_fee_to_receive_a_job_or_award(text):
    assert_reported("fee-for-offer", text)


@pytest.mark.parametrize("text", [
    "Pay the registration fee of Rs 5,000 at the school office to confirm your child's seat.",
    "Visa processing fee is Rs 9,000, payable at the embassy counter when you submit your application.",
    "Training fee Rs 3,000 is due before the course starts. Receipts are issued at the front desk.",
    "Your scholarship application has been received. Results will be announced in March.",
])
def test_ordinary_fee_messages_stay_quiet(text):
    assert_quiet(text)


@pytest.mark.parametrize("text", [
    "Your Netflix subscription of $49.99 has been renewed. If you did not authorize this, call 1-888-555-0142 now.",
    "Your Norton renewal of $349.99 was processed today. If you did not subscribe to this, call 1-800-555-0123 immediately.",
])
def test_subscription_charge_with_a_number_to_call(text):
    assert_reported("callback-charge", text)


@pytest.mark.parametrize("text", [
    "Your Netflix payment of Rs 1,100 was successful. Manage your plan in the app.",
    "Your subscription was renewed for Rs 999. To cancel, open Settings in the app.",
    "Invoice 2231 paid. If you have any questions, call our office on 021-35550123 during working hours.",
])
def test_subscription_receipts_stay_quiet(text):
    assert_quiet(text)


@pytest.mark.parametrize("text", [
    "Assalam o alaikum, main aap ka rishta daar hoon, mera number change ho gaya hai, abhi Rs 15000 jazzcash kar dein, kal wapas kar dunga.",
    "Bhai mera naya number save kar lo, purana number band hai. Zaroori kaam hai, Rs 20000 easypaisa kar do.",
])
def test_roman_urdu_number_change_with_money_ask(text):
    assert_reported("pk-new-number", text)


@pytest.mark.parametrize("text", [
    "Mera number change ho gaya hai, naya number save kar lein. Shaam ko call karta hoon.",
    "Bhai mera naya number 0300-1234567 hai, WhatsApp pe message kar dena.",
    "Number change ho gaya, Jazz ka naya package le liya, ab sasta hai.",
])
def test_number_change_without_money_stays_quiet(text):
    assert_quiet(text)


def test_roman_urdu_bijli_cut_with_number_to_call():
    assert_reported("pk-disconnect-threat",
                    "Aap ka bijli ka connection aaj raat kat jaye ga, foran is number par rabta karen 0312-5550199.")


def test_unpaid_bill_meter_removal_notice():
    assert_reported("disconnect-threat",
                    "Your electricity bill has not been paid. Final notice, your meter will be removed tomorrow. Download our app from the link to pay.")


@pytest.mark.parametrize("text", [
    "Dear customer, your electricity bill for November is Rs 4,120. Last date is 18 Dec. Pay on the official app or at any bank branch.",
    "Scheduled maintenance: electricity supply will be suspended in your area on Sunday from 9am to 1pm.",
    "Your overdue gas bill will incur a late surcharge. Pay at any bank branch.",
    "Bijli ka connection naya lagwane ke liye form jama karwayen.",
])
def test_utility_notices_stay_quiet(text):
    assert_quiet(text)


def test_fake_fia_case_against_your_cnic_with_payment():
    text = "This is FIA cyber crime wing. A case is registered against your CNIC. Pay Rs 20,000 to settle or you will be arrested today."
    assert_reported("pk-authority-case", text)
    assert analyze(text, PACKS).verdict == LIKELY_SCAM


def test_fake_agency_notice_against_your_sim():
    assert_reported("pk-authority-case",
                    "NCCIA notice: complaint filed against your SIM number for illegal activity. Contact the officer on 0300-5550111 immediately.")


@pytest.mark.parametrize("text", [
    "Your complaint has been registered against the shop. Complaint no. 4412. You will be updated by SMS.",
    "FBR reminder: file your income tax return by 30 Sep. Visit iris.fbr.gov.pk.",
    "Traffic police notice: e-challan of Rs 500 issued on your vehicle. Pay at the official portal.",
])
def test_genuine_authority_notices_stay_quiet(text):
    assert_quiet(text)


@pytest.mark.parametrize("text", [
    "The apartment is still available. I am abroad, so send the advance deposit to my account and I will courier you the keys.",
    "House for rent in DHA. I am currently overseas, transfer the booking amount first and my relative will hand over the keys.",
])
def test_landlord_abroad_wants_money_before_keys(text):
    assert_reported("remote-landlord", text)


@pytest.mark.parametrize("text", [
    "The apartment is still available. Viewings are on Saturday, bring your CNIC, advance rent is two months.",
    "I am abroad until March, so my brother will hand over the keys when you sign the agreement in person.",
    "Please send the advance deposit receipt to the office, and collect your keys on Monday.",
])
def test_ordinary_rental_messages_stay_quiet(text):
    assert_quiet(text)
