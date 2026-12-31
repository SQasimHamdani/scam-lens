# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.6.1] - 2026-12-31
A second probe of 20 made-up scams and 15 genuine look-alikes: 8 scams got no flags and 8 only SUSPICIOUS; all 20 now reach LIKELY SCAM and the 15 genuine messages stay quiet. The web checker gets the same rules (`site/packs.js` rebuilt, the parity test covers the new messages).
### Added
- `investment-lure`: "put in Rs 100,000 and get Rs 150,000 back in 15 days", "start with just $250 ... I will guide you", "deposit to get VIP signals", Roman Urdu "roz 3000 kamaye" / "pehle Rs 1000 laga kar dekho".
- `investment-coaching` and `wrong-number-opener` (a weak signal on its own): a stranger who "makes good money on crypto" and offers to show you, after a "sorry, wrong number".
- `romance-money`: "I have fallen for you ... I need $400 for my leave papers so we can meet".
- `boss-gift-cards`: a "CEO in a meeting" who wants gift cards bought and the codes sent.
- `relative-in-trouble`: "I am your grandson, I am in jail ... send $2,000 for bail".
- `fake-virus-alert`: "infected with 5 viruses, call Microsoft support" or "do not turn off your computer".
- `press-to-cancel`: "if this was not you press 1 to cancel the order".
- `is-this-you-lure`: "Is this you in this video?" with a link.
- `prize-fee`: a lucky draw or prize that needs a registration or delivery fee first.
- `new-number-money`: "this is my new number, can you pay my bill, I will pay you back".
- `pk-fake-challan`: a "pending e-challan" to pay at a link within hours.
### Changed
- `family-emergency-money` never matched "send $2,000" (no word boundary between a space and `$`); fixed, and "jail" and "prison" added.
- `prize` no longer fires on "you won the auction" (or bid, match, game, vote ...).
- `fee-for-offer` also covers "pay Rs 2,500 for the training kit and ID card first".
- `pk-relief-payment` also covers "eligible for ... aid. Send your CNIC", and the spellings Kafalat and Kifalat.
- `tech-support` and `callback-charge` are now groups, so their heavier new rules replace them instead of adding to the score.
### Known
- A gift card mentioned in an innocent message ("I bought you a gift card for your birthday") still raises a SUSPICIOUS `unusual-payment`; left for a separate change.

## [0.6.0] - 2026-12-30
### Added
- A private web checker in `site/`, published on GitHub Pages: paste a message in the browser and see the red flags, with the exact words that triggered them. It runs on the visitor's device, makes no network request (a Content-Security-Policy forbids it), shows links as plain text, and works on a phone, in the dark and with a keyboard or screen reader.
- `site/scamlens.js`, a port of the analysis engine (rule packs, negation, groups, `supporting` and `skip_if_warning`, link and look-alike-domain checks). `tests/test_web_parity.py` runs it and the Python engine over every message string in the test-suite plus emoji, upper-case and trailing-newline variants (1,688 cases) and requires identical verdicts, scores, findings, evidence and links.
- `tools/build_site.py` writes `site/packs.js` from the JSON packs; a test fails if it is out of date.

## [0.5.1] - 2026-12-28
### Added
- A caller who says a code was sent to your phone and asks you to "read it out" (or back, or to them) is now reported under `credential-request`.
- `loan-shaming`: loan-app threats to message your contacts and call you a defaulter.
- `overpayment`: "you refund me the extra" after a cheque or transfer that is too large.
- `fee-for-offer`: a fee "to confirm your offer" or "to receive your award" (visa, registration, security, processing fees).
- `remote-landlord`: a landlord who is abroad and wants an advance or booking amount before you see the home.
- `pk-disconnect-threat`: Roman Urdu "bijli ka connection aaj raat kat jaye ga ... rabta karen <number>".
- `pk-authority-case`: a fake FIA, police or NADRA case "against your CNIC" or SIM.

### Changed
- `callback-charge` also covers subscriptions, renewals and invoices ("if you did not authorize this, call ...").
- `disconnect-threat` also covers "bill has not been paid ... your meter will be removed".
- `pk-new-number` also covers a number change followed by a money ask, without the broken-phone story.

## [0.5.0] - 2026-12-26
### Changed
- Urgency words on their own ("Urgent: team meeting moved to 3pm", "reply immediately", "final notice: library book due") are no longer reported. `urgency` now counts only next to another finding, in text and in email. New rule option `supporting` (see CONTRIBUTING.md).
- A prize or lucky-draw phrase inside a warning sentence ("Beware of fake calls about lucky draw prizes", "Fraud alert: nobody will call you about a lottery win") is no longer reported. New rule option `skip_if_warning`; the same sentence only, so "Beware of fakes! Our lucky draw is real, you have won" is still reported.

### Added
- `family-emergency-money` and `pk-family-emergency`: "your child has been in an accident, send money to this account" and its Roman Urdu form. This was only rated suspicious before because of its urgency word.

## [0.4.4] - 2026-12-25
### Added
- `seed-phrase`: asking you to enter, share or confirm a wallet seed or recovery phrase, or a private key (a fake "Binance support" message was rated clean). "Never share your seed phrase" stays quiet.
- `recruiter-chat-app`: "we reviewed your CV ... contact our manager on WhatsApp/Telegram" job offers you never applied for.
- `too-good`: "deposit Rs 50000 and receive Rs 150000 in 7 days" and "100% safe / risk-free".
- `callback-charge`: fake order or payment alerts that say "if this was not you, call <number>".

### Notes
- Ordinary messages stay quiet: fixed deposits, booking deposits, "we reviewed your CV, interview on Monday", "money-back guaranteed", "if this wasn't you, change your password in the app".

## [0.4.3] - 2026-12-23
### Added
- Paid-task job scams ("get paid Rs 150 per like", "salary Rs 5000 to 20000 per day", "we pay for each task", "daily salary guaranteed") are reported by the `too-good` rule.
- Roman Urdu "KYC update ... warna account block ho jayega" is reported (`pk-kyc-block`).
- "My phone is broken, this is my temporary number" followed by a request for money is reported, in English and Roman Urdu (`pk-new-number`), and "Hello Mum, I dropped my phone, I am using a friend's number" is caught by `family-impersonation`.

### Notes
- Ordinary messages stay quiet: "salary is paid per day worked", "pay per click report", "paid per review after QA", "update your KYC at the branch", "my phone is broken, calling from the lab".

## [0.4.2] - 2026-12-22
### Fixed
- Genuine safety warnings are no longer reported as scams: Roman Urdu ("apna PIN kisi ko na batayen", "OTP mat batain") and English ("do not install AnyDesk", "we will never ask you to pay using gift cards", "do not tell anyone your PIN").
- "Do not delay, send the OTP" and "do not tell anyone, send your PIN" are no longer excused by the words "do not".

### Added
- Three scams that were missed: the "your electricity will be disconnected tonight, call this officer" message, "aap ka inaam nikla hai", and "money reached you by mistake, send it back" (English, and Roman Urdu in the `pk` pack).

## [0.4.1] - 2026-12-17
### Fixed
- Roman-Urdu requests to send a PIN, OTP or password (for example "apna PIN bhej dein") are now reported (#40).
- "Earn Rs. 5000 daily" and similar promises are no longer missed because of the full stop in "Rs." (#40).

## [0.4.0] - 2026-12-13
### Added
- Links written without `http://` or a path, such as `bank-login.example.top`, are now found and
  checked like any other link (#37).
- New rules: advance-fee and inheritance stories, crypto "send and I will double it" offers, fake
  virus warnings, and "call this number to cancel the charge" (#37).
- Wider patterns: a locked subscription or Apple ID, requests for card details, "guaranteed 20% weekly
  profit", "face arrest", a TeamViewer code request, and "could not be delivered, incorrect address" (#37).

### Fixed
- An announcement that lucky draw winners "will be announced" is no longer read as a prize claim (#37).

On a set of 20 typical scam messages, 19 are now flagged, up from 9; a set of harmless messages is
unchanged.

## [0.3.1] - 2026-12-12
### Fixed
- Genuine addresses of the listed brands are no longer reported as imitations: country sites of PayPal,
  Amazon, Google and DHL, `paypalobjects.com`, `microsoftonline.com`, `googlemail.com` and others (#34).
- Hosting domains such as `amazonaws.com` and `googleapis.com` no longer count as imitating the brand.
  A message that names the brand and links there is still flagged as a mismatch (#34).

## [0.3.0] - 2026-12-10
### Added
- `--email` checks a raw email (such as a saved `.eml` file): a Reply-To on another domain, a sender
  name that shows another address or claims a brand, and a sender domain that imitates one. HTML and
  encoded bodies are decoded; attachments are not read (#29).

### Fixed
- Terminal control codes in a message are no longer printed (#31).
- A long run of text such as `a-a-a-...` no longer takes many seconds to scan for links (#31).

## [0.2.1] - 2026-12-07
### Fixed
- Ordinary words that begin with a brand name, such as `amazonia`, `amazonas` and `amazonite`, are no
  longer reported as imitating Amazon; real bait such as `amazon-login` or `amazonassist` still is (#23).
- Text piped in on Windows is read as UTF-8 (or UTF-16 with a byte order mark) instead of the system
  code page, so look-alike links piped in were being missed (#25).

## [0.2.0] - 2026-12-03
### Added
- New wording rules: a warrant "issued in your name" or "avoid arrest", a refund or payment "waiting"
  to be claimed, a service cut off unless you pay, and requests to send or confirm an ID, passport or
  social security number (#17).
- `--file` also reads UTF-16 files, which Windows PowerShell 5.1 writes when you redirect output (#11).
- A set of made-up everyday messages and common scams that checks the verdicts end to end (#17).
- Optional `group` field for rules in a pack, so overlapping rules score once (#3).

### Changed
- The `global` pack always applies; `-p` adds regional packs to it instead of replacing it (#13).
  A regional pack can no longer be used on its own from the command line.
- Short brand names (five letters or fewer) match a link only as a separate word or joined to
  typical bait wording, so `groups` or `pineapple` are no longer read as UPS or Apple (#9). A short
  name joined to other words, such as `upsfee`, is no longer reported as an imitation.

### Fixed
- A brand name inside a hyphenated word such as `follow-ups` is no longer read as a mention (#15).
- `--file` prints a one-line error and exits 64 for missing, unreadable or non-UTF-8 files, instead
  of a traceback (#11).
- Links that imitate a brand with Cyrillic or Greek look-alike letters are now flagged, as are
  host names that mix alphabets (#7).
- No more crash on Windows when look-alike or non-Latin characters are printed to redirected or
  piped output (#5).
- The same clue is no longer scored twice when packs overlap (#3). Some messages that were
  *likely a scam* only because of the double count are now *suspicious*.

## [0.1.0] - 2026-11-24
### Added
- Rule-based analyzer with plain-language explanations for each red flag.
- Link checks: shorteners, raw IP addresses, punycode, `user@host` trick, abused domain endings,
  and brand look-alike or mismatch.
- Rule packs: `global` and a starter `pk` pack; support for custom packs via `--pack-file`.
- Command-line interface with JSON output and script-friendly exit codes; Python API.
- Test suite and continuous integration.
