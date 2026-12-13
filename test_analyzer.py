from analyzer import analyze, analyze_url, analyze_message


def test_official_domain_is_safe():
    r = analyze_url("https://www.irctc.co.in/nget/train-search")
    assert r["verdict"] == "Looks safe"


def test_brand_in_fake_domain_is_flagged():
    r = analyze_url("http://sbi-kyc-update.xyz/login")
    assert r["verdict"] == "Dangerous"
    assert any("sbi" in f["reason"] for f in r["findings"])


def test_lookalike_domain():
    r = analyze_url("http://paytrn.com/verify/wallet")
    assert r["score"] >= 30
    assert any("misspelling" in f["reason"] or "brand" in f["reason"] for f in r["findings"])


def test_ip_address_link():
    r = analyze_url("http://192.168.10.5/bank/login")
    assert r["score"] >= 30


def test_scam_message():
    msg = ("Dear customer, your SBI account will be blocked today. "
           "Update KYC immediately and share the OTP: http://sbi-kyc-update.xyz/login")
    r = analyze_message(msg)
    assert r["verdict"] == "Dangerous"
    assert r["links"][0]["verdict"] == "Dangerous"


def test_upi_receive_scam():
    r = analyze_message("Congratulations! You won Rs 5000 cashback. Enter your UPI PIN to receive the money.")
    assert r["score"] >= 30


def test_normal_message():
    r = analyze_message("Hi, class is moved to 2 pm tomorrow. Bring your lab record.")
    assert r["verdict"] == "Looks safe"


def test_auto_mode():
    assert analyze("bit.ly/abc123")["mode"] == "link"
    assert analyze("hello there, how are you")["mode"] == "message"
