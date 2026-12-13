// PhishLens analyzer, browser version (same rules as phishlens/analyzer.py)
(function (root) {
  const BRANDS = ["sbi","onlinesbi","hdfc","hdfcbank","icici","icicibank","axisbank","kotak","paytm","phonepe","gpay","googlepay","amazon","flipkart","irctc","incometax","uidai","aadhaar","npci","epfo","indiapost","bescom","airtel","jio","netflix","whatsapp","instagram","facebook"];
  const OFFICIAL = new Set(["onlinesbi.sbi","sbi.co.in","hdfcbank.com","icicibank.com","axisbank.com","kotak.com","paytm.com","phonepe.com","amazon.in","amazon.com","flipkart.com","irctc.co.in","incometax.gov.in","uidai.gov.in","npci.org.in","epfindia.gov.in","indiapost.gov.in","bescom.co.in","airtel.in","jio.com","netflix.com","whatsapp.com","instagram.com","facebook.com","google.com"]);
  const SHORT = new Set(["bit.ly","tinyurl.com","t.co","goo.gl","is.gd","cutt.ly","rb.gy","shorturl.at","tiny.cc","ow.ly"]);
  const TLDS = new Set(["xyz","top","club","online","site","icu","buzz","live","click","link","work","rest","tk","ml","ga","cf","gq","shop"]);
  const PATHW = ["login","verify","kyc","update","secure","account","bank","refund","reward","unlock","otp","pan","aadhaar","wallet"];
  const MSG = [
    [25,/\b(kyc|pan|aadhaar)\b.{0,40}\b(update|expire|expired|block|suspend)/,"Asks you to update KYC/PAN/Aadhaar under threat of blocking"],
    [25,/\b(share|send|tell|enter)\b.{0,25}\b(otp|pin|cvv|password)\b/,"Asks for an OTP, PIN, CVV or password (no real bank does this)"],
    [20,/\b(account|card|sim|number)\b.{0,30}\b(block|blocked|suspend|deactivat)/,"Threatens to block your account, card or SIM"],
    [20,/\b(lottery|won|winner|prize|cashback|reward|gift)\b/,"Promises a prize, reward or cashback"],
    [15,/\b(urgent|immediately|within 24 ?hours|today only|last chance|act now)\b/,"Creates false urgency"],
    [20,/\b(electricity|power)\b.{0,40}\b(disconnect|cut)/,"Electricity disconnection threat (a common bill scam)"],
    [20,/\b(enter|use)\b.{0,20}\bupi pin\b.{0,30}\b(receive|get|credit)/,"Says you must enter a UPI PIN to receive money (PIN is only for paying)"],
    [20,/\.apk\b|install (this|the) app|anydesk|teamviewer|quicksupport/,"Asks you to install an APK or remote-access app"],
    [15,/\b(work from home|part[- ]time job|earn rs\.?|earn ₹|daily income|like videos)\b/,"Too-good-to-be-true job or task offer"],
    [10,/\b(dear customer|dear user|valued customer)\b/,"Generic greeting instead of your name"],
    [15,/\b(customs|parcel|courier|fedex)\b.{0,40}\b(seized|held|drugs|pay)/,"Parcel/customs scare (a common 'digital arrest' opener)"],
  ];
  const URL_RE = /(https?:\/\/[^\s<>"']+|www\.[^\s<>"']+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}(?:\/[^\s]*)?)/gi;

  function lev(a, b) { let p = [...Array(b.length + 1).keys()]; for (let i = 1; i <= a.length; i++) { const c = [i]; for (let j = 1; j <= b.length; j++) c.push(Math.min(p[j] + 1, c[j - 1] + 1, p[j - 1] + (a[i - 1] !== b[j - 1] ? 1 : 0))); p = c; } return p[b.length]; }
  function regDomain(h) { const p = h.split("."); if (p.length >= 3 && ["co","gov","org","net","ac","edu"].includes(p[p.length - 2])) return p.slice(-3).join("."); return p.slice(-2).join("."); }
  function verdict(s) { return s >= 60 ? "Dangerous" : s >= 30 ? "Suspicious" : "Looks safe"; }

  function analyzeUrl(raw) {
    let url = raw.trim(); if (!/^[a-z]+:\/\//i.test(url)) url = "http://" + url;
    let u; try { u = new URL(url); } catch (e) { return { input: raw, score: 0, verdict: "Unknown", findings: [{ points: 0, reason: "Could not read a domain from this link" }] }; }
    const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, ""); const F = []; const add = (p, r) => F.push({ points: p, reason: r });
    const reg = regDomain(host); const official = OFFICIAL.has(host) || OFFICIAL.has(reg);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":")) add(30, "Uses a raw IP address instead of a domain name");
    if (u.protocol === "http:") add(10, "Not encrypted (http, not https)");
    if (/^[a-z]+:\/\/[^/]*@/i.test(url)) add(25, "Has an '@' in the address, which hides the real destination");
    if (host.startsWith("xn--") || host.includes(".xn--")) add(25, "Punycode domain, often used for look-alike letters");
    if (SHORT.has(reg)) add(15, "Shortened link hides where it really goes");
    const tld = host.split(".").pop(); if (TLDS.has(tld)) add(15, `Cheap top-level domain '.${tld}' that scammers use a lot`);
    if ((host.match(/\./g) || []).length >= 4) add(10, "Unusually many subdomains");
    if ((reg.match(/-/g) || []).length >= 2) add(10, "Many hyphens in the domain name");
    if (url.length > 100) add(5, "Very long link");
    if (!official) {
      const labels = host.split(/[.-]/); let hit = null;
      outer: for (const b of BRANDS) for (const l of labels) {
        if (l === b || (b.length >= 4 && l.includes(b))) { hit = [b, "contains"]; break outer; }
        if (b.length >= 5) { const d = lev(l, b); if (d > 0 && d <= 2) { hit = [b, "looks like"]; break outer; } }
      }
      if (hit) add(35, hit[1] === "contains" ? `Domain contains the brand '${hit[0]}' but is not its official site` : `Domain is a misspelling of '${hit[0]}' (look-alike)`);
    }
    const path = (u.pathname + "?" + u.search).toLowerCase(); const w = PATHW.filter(x => path.includes(x));
    if (w.length) add(Math.min(20, 7 * w.length), "Link path uses bait words: " + w.slice(0, 4).join(", "));
    let score = Math.min(100, F.reduce((a, f) => a + f.points, 0));
    if (official && score < 40) { F.push({ points: 0, reason: `${reg} is a known official domain` }); score = Math.min(score, 10); }
    return { input: raw, domain: host, score, verdict: verdict(score), findings: F };
  }

  function analyzeMessage(text) {
    const lower = text.toLowerCase(); const F = [];
    for (const [p, re, r] of MSG) if (re.test(lower)) F.push({ points: p, reason: r });
    const links = (text.match(URL_RE) || []).map(s => s.replace(/[.,)]+$/, "")).slice(0, 5).map(analyzeUrl);
    if (links.length) { const worst = Math.max(...links.map(l => l.score)); F.push(worst >= 40 ? { points: 25, reason: "Contains a risky link (see link analysis)" } : { points: 5, reason: "Contains a link; open only if you expected it" }); }
    if (/\b(call|whatsapp|contact)\b.{0,20}\b[6-9]\d{9}\b/.test(lower)) F.push({ points: 10, reason: "Asks you to call or message a personal mobile number" });
    const score = Math.min(100, F.reduce((a, f) => a + f.points, 0));
    return { input: text, score, verdict: verdict(score), findings: F, links };
  }

  function analyze(text) {
    const t = text.trim(); URL_RE.lastIndex = 0;
    const m = t.match(new RegExp("^" + URL_RE.source + "$", "i"));
    if (!t.includes(" ") && m) return { mode: "link", ...analyzeUrl(t) };
    return { mode: "message", ...analyzeMessage(t) };
  }
  root.PhishLens = { analyze, analyzeUrl, analyzeMessage };
  if (typeof module !== "undefined") module.exports = root.PhishLens;
})(typeof window !== "undefined" ? window : globalThis);
