"""Three scam families that were missed: paid-task jobs, KYC updates, and 'temporary number' impersonation.
All messages are made up. Genuine notices of the same kind must stay quiet."""
import pytest

from scam_lens import NO_KNOWN_RED_FLAGS, analyze, load_pack

PACKS = [load_pack("global"), load_pack("pk")]


def result(text):
    return analyze(text, PACKS)


def ids(text):
    return {f.rule_id for f in result(text).findings}


@pytest.mark.parametrize("text", [
    "Part-time job: like YouTube videos and get paid Rs 150 per like. Earn up to Rs 8000 daily. WhatsApp 0300 1234567.",
    "Hiring online task workers. Complete simple tasks, salary Rs 5000 to 20000 per day, no experience needed. Message us.",
    "We pay for each task you complete: like, follow, rate hotels. Daily salary guaranteed, join our Telegram group.",
    "Remote job offer: high daily salary for simple tasks, just rate products on Amazon from your phone.",
])
def test_paid_task_job_scams_are_reported(text):
    assert "too-good" in ids(text), ids(text)


@pytest.mark.parametrize("text", [
    "Dear customer, your KYC is expired. Update your KYC today or your account will be blocked: http://bank-kyc-update.example.net",
    "Your account will be suspended. Please update KYC now by clicking the link below.",
    "Aap ka KYC update nahi hai. Abhi update karein warna account block ho jayega.",
    "Complete your KYC verification immediately, send your CNIC photo and card number to 0300 1234567.",
])
def test_kyc_update_pressure_is_reported(text):
    assert result(text).verdict != NO_KNOWN_RED_FLAGS, ids(text)


@pytest.mark.parametrize("text", [
    "Hi, this is Ali. My phone is broken, this is my temporary number. Please save it and send me Rs 5000 urgently.",
    "Salam, mera phone kharab ho gaya hai, ye mera temporary number hai. Mujhe urgent paise bhej dein.",
    "Hello Mum, I dropped my phone in water, I am using a friend's number. Can you pay a bill for me today?",
])
def test_temporary_number_impersonation_is_reported(text):
    assert result(text).verdict != NO_KNOWN_RED_FLAGS, ids(text)


@pytest.mark.parametrize("text", [
    "Your KYC documents were received and verified. No further action is needed.",
    "Reminder from the bank: we never ask for your PIN or CNIC photo over SMS or WhatsApp. Visit a branch to update your KYC.",
    "Branch notice: bring your original CNIC to update your KYC at the counter.",
    "We are hiring a part-time bookkeeper, interview on Monday at our office, salary discussed in person.",
    "My phone is broken so I will call you from the office landline tomorrow.",
    "Hi, this is my new number, saved? See you at dinner on Friday.",
    "Your task list for today: finish the report, rate the vendors in the sheet, email the team.",
])
def test_ordinary_messages_stay_quiet(text):
    assert result(text).verdict == NO_KNOWN_RED_FLAGS, ids(text)


@pytest.mark.parametrize("text", [
    "Our driver salary is paid per day worked, see the roster at the depot.",
    "Pay per click advertising report for November is attached.",
    "Freelancers are paid per review after QA approval, see the contract.",
    "Earn points per task in our loyalty app.",
    "Hi Dad, my phone is broken so I'm calling from the lab, back at 6.",
    "Mera phone kharab ho gaya tha, naya number ye hai, kal milte hain.",
    "Branch par aa kar KYC update karein, original CNIC saath layein.",
])
def test_more_ordinary_messages_stay_quiet(text):
    assert result(text).verdict == NO_KNOWN_RED_FLAGS, ids(text)


def test_roman_urdu_kyc_threat_and_new_number_money_request_are_reported():
    assert "pk-kyc-block" in ids("Aap ka account block ho jayega agar KYC update na kiya. Abhi update karein, warna account band ho jayega.")
    assert "pk-new-number" in ids("Mera phone gir gaya, naya number ye hai. Jaldi 5000 bhej do.")
