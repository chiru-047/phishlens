# PhishLens

Paste a suspicious link, SMS, WhatsApp or email message and get a risk score from 0 to 100, with the reasons in plain words.

**Live demo:** https://chiru-047.github.io/phishlens/ · **Demo video:** [demo.mp4](demo.mp4)

## Why

Most online fraud in India starts with a message: "your KYC has expired", "your electricity will be cut tonight", "enter your UPI PIN to receive cashback". Existing tools either just say "unsafe" with no reason or need you to know what a domain is. PhishLens explains *why* something looks risky, so people learn to spot the next one themselves.

## What it checks

**Links:** raw IP addresses, http instead of https, `@` tricks, punycode look-alike letters, URL shorteners, cheap TLDs (.xyz, .top, ...), too many subdomains or hyphens, brand names inside fake domains (`sbi-kyc-update.xyz`), misspelled brands (`paytrn.com`, edit distance), and bait words in the path (login, verify, kyc, refund).

**Messages:** KYC/PAN/Aadhaar threats, requests for OTP/PIN/CVV, account or SIM blocking threats, prizes and cashback, false urgency, electricity disconnection scams, "enter UPI PIN to receive money", APK / AnyDesk installs, fake part-time jobs, parcel/customs scares, personal phone numbers, and every link inside the message is scored too.

Known official domains (irctc.co.in, onlinesbi.sbi, uidai.gov.in, ...) are recognised so real links are not flagged.

## Files

| File | What it is |
|---|---|
| `analyzer.py` | Rules engine (Python) |
| `analyzer.js` | Same rules in JavaScript, used by the web page |
| `index.html` | Single-page web app; runs fully in the browser |
| `app.py` | Flask server: serves the page and `POST /api/scan` |
| `test_analyzer.py` | 8 pytest tests |

## Run it

```bash
pip install -r requirements.txt
python app.py          # open http://127.0.0.1:5000
python -m pytest -q    # run the tests
```

Or just open `index.html` in a browser.

## API

`POST /api/scan` with `{"text": "<link or message>"}` returns the mode (link/message), score, verdict and findings.

## Stack

Python, Flask, HTML/CSS/JavaScript, pytest. No external API calls; nothing you paste is stored.

## Next steps

- Small ML model trained on public phishing URL datasets, blended with the rule score
- UPI QR checks (decode the intent, flag "collect" requests shown as "receive")
- Hindi and Kannada explanations
- Android share target and one-tap reporting to cybercrime.gov.in
