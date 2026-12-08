"""Rule-based message and URL threat detection for SENTINEL X.

All results are deterministic and explainable. URLs are parsed structurally
and are never visited.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import parse_qs, unquote, urlparse

URL_RE = re.compile(r"(?:(?:https?|ftp)://|www\.)[^\s<>\"']+", re.IGNORECASE)
BARE_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|co|info|biz|top|xyz|online|site|shop|live|link|click|"
    r"zip|mov|app|dev|finance|bank|support|help)\b(?:/[^\s<>\"']*)?",
    re.IGNORECASE,
)

SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "link", "country", "stream", "gq",
    "tk", "ml", "cf", "ga", "work", "party", "review", "loan", "win", "bid",
    "download", "support", "help", "online", "site", "shop", "live", "cam",
    "rest", "monster", "quest", "cyou", "sbs", "fit", "beauty", "makeup",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy", "tiny.cc", "bit.do",
    "shorte.st", "adf.ly", "bl.ink", "lnkd.in", "s.id", "trib.al",
}

REDIRECT_PARAMS = {
    "url", "redirect", "redirect_url", "next", "target", "dest", "destination",
    "continue", "return", "returnurl", "return_url", "goto", "out", "link",
}

PATH_KEYWORDS = {
    "login", "signin", "sign-in", "verify", "verification", "account", "update",
    "secure", "security", "confirm", "password", "billing", "payment", "wallet",
    "recovery", "unlock", "authorize", "authorise", "support", "invoice",
    "session", "authenticate", "credential",
}

EXECUTABLE_EXTENSIONS = {
    ".exe", ".apk", ".scr", ".bat", ".cmd", ".msi", ".vbs", ".jar", ".ps1",
}

SAFE_RECOMMENDATIONS = [
    "Stay alert even when a message looks routine; verify unexpected requests through an official channel.",
    "Hover over links before clicking and confirm the destination domain.",
]

COMMON_RECOMMENDATIONS = [
    "Do not enter passwords, one-time codes, or card details from a link in the message.",
    "Verify the sender using a phone number or website you already trust, not the contact details provided.",
    "Report and delete the message after confirming it is unwanted.",
]

HIGH_RECOMMENDATIONS = [
    "Do not click any links, open attachments, or reply to the message.",
    "If credentials were shared, change the password immediately and enable multi-factor authentication.",
    "Report the message to your IT/security team and to the impersonated organisation.",
]


MESSAGE_RULES = [
    {
        "id": "urgency",
        "label": "Urgency or pressure tactics",
        "weight": 14,
        "patterns": [
            r"\burgent(?:ly)?\b", r"\bimmediately\b", r"\bact now\b", r"\bright away\b",
            r"\bfinal (?:notice|warning|reminder)\b", r"\blast chance\b",
            r"\bwithin \d+ (?:minutes?|hours?|days?)\b",
            r"\bexpires? (?:today|soon|in)\b", r"\btime[- ]sensitive\b",
            r"\bdon'?t delay\b", r"\bavoid (?:suspension|closure)\b",
        ],
    },
    {
        "id": "financial",
        "label": "Financial request or lure",
        "weight": 16,
        "patterns": [
            r"\bwire transfer\b", r"\bbank transfer\b", r"\bpayment\b",
            r"\binvoice\b", r"\bgift cards?\b", r"\bprepaid card\b",
            r"\bbitcoin\b", r"\bcrypto(?:currency)?\b", r"\bwallet\b",
            r"\brefund\b", r"\bprize\b", r"\blottery\b", r"\binheritance\b",
            r"\boutstanding (?:balance|payment)\b", r"\bpayment failed\b",
            r"\b(?:usd|inr|gbp|eur|\$)\s?\d[\d,.]*\b",
            r"\btransfer (?:funds|money)\b", r"\bclaim your\b", r"\bunclaimed\b",
        ],
    },
    {
        "id": "credentials",
        "label": "Request for credentials or personal data",
        "weight": 22,
        "patterns": [
            r"\bpassword\b", r"\bpasscode\b", r"\bpin\b", r"\botp\b",
            r"\bone[- ]time (?:password|code)\b", r"\bcredentials?\b",
            r"\bverify (?:your )?(?:account|identity|details)\b",
            r"\bconfirm (?:your )?(?:account|identity|details|password)\b",
            r"\bsocial security\b", r"\bssn\b", r"\bcredit card\b", r"\bcvv\b",
            r"\bdate of birth\b", r"\bcard number\b", r"\baccount number\b",
            r"\blogin details\b", r"\bsign[- ]?in details\b",
        ],
    },
    {
        "id": "impersonation",
        "label": "Possible brand or authority impersonation",
        "weight": 12,
        "patterns": [
            r"\bpaypal\b", r"\bamazon\b", r"\bapple\b", r"\bmicrosoft\b",
            r"\bgoogle\b", r"\bnetflix\b", r"\bfacebook\b", r"\binstagram\b",
            r"\bwhatsapp\b", r"\b(?:your )?bank\b", r"\birs\b",
            r"\btax (?:office|department)\b", r"\bsupport team\b",
            r"\bsecurity team\b", r"\bit (?:support|department)\b", r"\bceo\b",
            r"\bhr department\b", r"\baccount (?:team|services)\b",
            r"\bgovernment\b", r"\bcustoms\b", r"\bpolice\b",
        ],
    },
    {
        "id": "threats",
        "label": "Threat of account loss or legal action",
        "weight": 18,
        "patterns": [
            r"\baccount (?:will be|has been|may be) (?:suspended|locked|closed|terminated|compromised)\b",
            r"\bpermanently (?:locked|closed|suspended)\b",
            r"\blegal action\b", r"\bfine\b", r"\bpenalty\b",
            r"\bunauthori[sz]ed (?:login|access|activity|transaction)\b",
            r"\bunusual (?:activity|login|sign[- ]?in)\b",
            r"\bsecurity alert\b", r"\bsecurity breach\b",
            r"\bavoid (?:deletion|suspension)\b", r"\bwithin 24 hours\b",
            r"\botherwise your account\b",
        ],
    },
    {
        "id": "phishing_patterns",
        "label": "Generic phishing phrasing",
        "weight": 10,
        "patterns": [
            r"\bdear (?:customer|user|client|member|account holder)\b",
            r"\bclick (?:here|below|the link|this link)\b", r"\bkindly\b",
            r"\bdo not (?:reply|ignore)\b",
            r"\bupdate (?:your )?(?:information|details|payment)\b",
            r"\bverify your (?:email|account|information)\b",
            r"\bconfirm your (?:email|account|information)\b",
            r"\bif you did not (?:request|authori[sz]e)\b",
            r"\bthis is (?:a )?(?:final|last) (?:warning|notice)\b",
            r"\bfor security reasons\b", r"\bunusual request\b",
        ],
    },
    {
        "id": "secrecy",
        "label": "Secrecy or unusual payment method",
        "weight": 14,
        "patterns": [
            r"\bconfidential(?:ly)?\b", r"\bdo not (?:tell|inform|discuss)\b",
            r"\bkeep this (?:secret|between us)\b",
            r"\bgift card (?:codes?|numbers?)\b",
            r"\bsend (?:money|funds|payment)\b", r"\bcash(?:ier'?s)? check\b",
            r"\bmoney order\b",
        ],
    },
]


def _clamp(value: float) -> int:
    return max(0, min(100, int(round(value))))


def _classify(score: int) -> str:
    if score >= 65:
        return "High Risk"
    if score >= 30:
        return "Suspicious"
    return "Safe"


def _clean_url(value: str) -> str:
    return value.rstrip(".,;:!?)]}'\" ")


def _extract_links(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for match in list(URL_RE.finditer(text)) + list(BARE_DOMAIN_RE.finditer(text)):
        url = _clean_url(match.group(0))
        key = url.lower()
        if url and key not in seen:
            seen.add(key)
            found.append(url)
    return found


def _matched_terms(text: str, patterns: list[str], limit: int = 3) -> list[str]:
    terms: list[str] = []
    seen: set[str] = set()
    for pattern in patterns:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            term = re.sub(r"\s+", " ", match.group(0)).strip().lower()
            if term and term not in seen:
                seen.add(term)
                terms.append(term)
                if len(terms) >= limit:
                    return terms
    return terms


def analyze_message(text: str) -> dict:
    """Analyse a message for rule-based phishing indicators."""
    cleaned = (text or "").strip()
    if not cleaned:
        raise ValueError("Paste a message to analyse.")
    if len(cleaned) > 10000:
        raise ValueError("Message is too long (maximum 10,000 characters).")

    lowered = cleaned.lower()
    indicators: list[dict] = []
    total_score = 0

    for rule in MESSAGE_RULES:
        terms = _matched_terms(lowered, rule["patterns"])
        if terms:
            weight = rule["weight"]
            total_score += weight
            detail = "Matched: " + ", ".join(f'"{term}"' for term in terms)
            indicators.append(
                {
                    "label": rule["label"],
                    "detail": detail,
                    "weight": weight,
                    "type": rule["id"],
                }
            )

    links = _extract_links(cleaned)
    suspicious_link_count = 0
    highest_link_score = 0
    if links:
        for link in links[:5]:
            try:
                url_result = analyze_url(link)
            except ValueError:
                continue
            highest_link_score = max(highest_link_score, url_result["risk_score"])
            if url_result["classification"] != "Safe":
                suspicious_link_count += 1

        if suspicious_link_count:
            weight = min(20, max(10, round(highest_link_score * 0.3)))
            total_score += weight
            indicators.append(
                {
                    "label": "Suspicious embedded link",
                    "detail": (
                        f"{suspicious_link_count} of {len(links)} link(s) scored as "
                        f"suspicious; highest structural URL risk {highest_link_score}/100."
                    ),
                    "weight": weight,
                    "type": "suspicious_link",
                }
            )
        elif any(m in lowered for m in ("http://", "https://", "www.")):
            weight = 4
            total_score += weight
            indicators.append(
                {
                    "label": "Embedded hyperlink",
                    "detail": (
                        f"{len(links)} link(s) found. The link structure looked benign, "
                        "but unexpected links still require caution."
                    ),
                    "weight": weight,
                    "type": "link_present",
                }
            )

    score = _clamp(total_score)
    classification = _classify(score)

    if indicators:
        top_labels = ", ".join(item["label"] for item in indicators[:3])
        explanation = (
            f"The message scored {score}/100 based on {len(indicators)} detected "
            f"indicator group(s). The strongest signals were: {top_labels}. "
            "This is a transparent rule-based assessment, not proof of malicious intent."
        )
    else:
        explanation = (
            "No significant phishing indicators were found by the rule engine. "
            "The message does not show the common urgency, credential, financial, or "
            "impersonation patterns used in this detector. Treat the result as a "
            "baseline signal, not a guarantee of safety."
        )

    if classification == "High Risk":
        precautions = COMMON_RECOMMENDATIONS + HIGH_RECOMMENDATIONS
    elif classification == "Suspicious":
        precautions = COMMON_RECOMMENDATIONS + [
            "Open the organisation's website manually instead of using any link in the message.",
        ]
    else:
        precautions = SAFE_RECOMMENDATIONS

    return {
        "module": "message",
        "risk_score": score,
        "classification": classification,
        "indicators": indicators,
        "explanation": explanation,
        "precautions": precautions,
        "meta": {
            "links_found": len(links),
            "suspicious_links": suspicious_link_count,
            "characters": len(cleaned),
        },
    }


def analyze_url(raw_url: str) -> dict:
    """Structurally analyse a URL without opening or resolving it."""
    original = (raw_url or "").strip()
    if not original:
        raise ValueError("Enter a URL to analyse.")
    if len(original) > 2048:
        raise ValueError("URL is too long (maximum 2,048 characters).")
    if re.search(r"\s", original):
        raise ValueError("URLs cannot contain spaces. Check the address and try again.")

    if re.match(r"^[a-z][a-z0-9+.-]*://", original, re.IGNORECASE):
        candidate = original
    else:
        candidate = "http://" + original

    parsed = urlparse(candidate)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise ValueError("Only http:// and https:// URLs are supported.")

    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("The URL does not contain a valid hostname.")
    if not re.fullmatch(r"[a-z0-9._:\-\[\]]+", host):
        raise ValueError("The hostname contains unsupported characters.")
    if "." not in host and host not in {"localhost"}:
        raise ValueError("Enter a complete URL including a domain name.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("The URL contains an invalid port number.") from exc

    indicators: list[dict] = []
    score = 0

    def add(label: str, detail: str, weight: int, kind: str) -> None:
        nonlocal score
        score += weight
        indicators.append(
            {"label": label, "detail": detail, "weight": weight, "type": kind}
        )

    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False

    if scheme == "http":
        add(
            "Unencrypted HTTP connection",
            "The URL uses http://, so traffic would not be protected by TLS.",
            15,
            "https",
        )

    if not re.match(r"^[a-z][a-z0-9+.-]*://", original, re.IGNORECASE):
        add(
            "Scheme omitted",
            "No https:// prefix was supplied, so the link would use an unencrypted fallback.",
            6,
            "scheme",
        )

    if is_ip:
        add(
            "IP address instead of a domain",
            f"The host is the raw IP address {host}; legitimate public services usually use named domains.",
            30,
            "ip_host",
        )

    if "@" in parsed.netloc:
        add(
            "Credential-style URL",
            "The URL contains '@', which can hide the real destination before the hostname.",
            22,
            "at_sign",
        )

    if "xn--" in host:
        add(
            "Punycode hostname",
            "The hostname uses punycode (xn--), which can disguise look-alike international characters.",
            24,
            "punycode",
        )

    labels = host.split(".")
    if not is_ip and len(labels) >= 4:
        add(
            "Deeply nested subdomains",
            f"The host has {len(labels) - 2} subdomain labels, a common way to make a fake domain look official.",
            10,
            "subdomains",
        )

    hyphen_count = host.count("-")
    if not is_ip and hyphen_count >= 2:
        add(
            "Hyphenated hostname",
            f"The hostname contains {hyphen_count} hyphens, often used in impersonation domains such as 'secure-login'.",
            8 if hyphen_count < 4 else 12,
            "hyphens",
        )

    if not is_ip and re.search(r"\d", host):
        add(
            "Digits in hostname",
            "The hostname mixes numbers with a brand-like name, which can indicate a generated look-alike domain.",
            6,
            "digits",
        )

    tld = labels[-1] if labels else ""
    if tld in SUSPICIOUS_TLDS:
        add(
            "High-abuse top-level domain",
            f".{tld} is frequently observed in low-cost phishing campaigns. A TLD alone is not proof of malice.",
            18,
            "tld",
        )

    if host in SHORTENERS or any(host.endswith("." + item) for item in SHORTENERS):
        add(
            "URL shortener",
            f"{host} hides the final destination. The expanded address cannot be verified without visiting it.",
            30,
            "shortener",
        )

    if port is not None and port not in {80, 443}:
        add(
            "Non-standard network port",
            f"The URL specifies port {port} instead of the usual 80 or 443.",
            16,
            "port",
        )

    query_text = unquote(parsed.query or "")
    query_pairs = parse_qs(parsed.query or "", keep_blank_values=True)
    redirect_matches = [
        key for key in query_pairs if key.lower() in REDIRECT_PARAMS
    ]
    if redirect_matches or re.search(
        r"(?:url|redirect|next|target|dest|continue|return)=https?%?3?[a:]/",
        query_text,
        re.IGNORECASE,
    ):
        add(
            "Redirect parameter",
            "The URL carries a redirect-style parameter, which may forward users to a different site.",
            14,
            "redirect",
        )

    path_and_query = unquote((parsed.path or "") + "?" + (parsed.query or "")).lower()
    matched_keywords = sorted(
        keyword for keyword in PATH_KEYWORDS if keyword in path_and_query
    )
    if matched_keywords:
        add(
            "Sensitive keywords in path or query",
            "The address mentions: " + ", ".join(matched_keywords[:4]) + ".",
            12 if len(matched_keywords) < 3 else 16,
            "keywords",
        )

    encoded_count = original.count("%")
    if encoded_count >= 4:
        add(
            "Heavy percent-encoding",
            f"The URL contains {encoded_count} percent-encoded sequences, which can obscure its real structure.",
            8 if encoded_count < 8 else 12,
            "encoding",
        )
    if "%00" in original.lower():
        add(
            "Null-byte encoding",
            "A %00 sequence can be used to confuse naive URL parsers.",
            14,
            "null_byte",
        )

    if len(original) > 200:
        add(
            "Very long URL",
            f"The address is {len(original)} characters long, which can hide malicious sections.",
            12,
            "length",
        )
    elif len(original) > 120:
        add(
            "Long URL",
            f"The address is {len(original)} characters long; review the hostname carefully.",
            8,
            "length",
        )

    if len(host) > 40:
        add(
            "Long hostname",
            f"The hostname is {len(host)} characters long, making the real domain harder to spot.",
            6,
            "host_length",
        )

    if "//" in (parsed.path or ""):
        add(
            "Double slash in path",
            "Repeated slashes in the path can be used to confuse the displayed destination.",
            8,
            "double_slash",
        )

    path_lower = (parsed.path or "").lower()
    if any(path_lower.endswith(ext) for ext in EXECUTABLE_EXTENSIONS):
        add(
            "Executable file download",
            "The path ends with a file type commonly used to deliver malware.",
            14,
            "executable",
        )

    score = _clamp(score)
    classification = _classify(score)

    if indicators:
        explanation = (
            f"The URL scored {score}/100 from {len(indicators)} structural indicator(s). "
            "The assessment is based only on the text of the link; the destination was "
            "not visited and was not checked against a live threat-intelligence feed."
        )
    else:
        explanation = (
            "No suspicious structural indicators were found. The URL was not visited and "
            "this result does not certify that the destination is safe or trustworthy."
        )

    if classification == "High Risk":
        precautions = [
            "Do not open this link from the message; navigate to the organisation's site manually.",
            "If the link was already opened, avoid entering credentials or downloading files.",
            "Report the link to your IT/security team or the impersonated brand.",
        ]
    elif classification == "Suspicious":
        precautions = [
            "Verify the destination domain before clicking, character by character.",
            "Prefer a bookmarked or manually typed official address.",
            "Do not enter credentials, payment details, or one-time codes after following the link.",
        ]
    else:
        precautions = [
            "The structure looks ordinary, but still confirm the domain belongs to the expected organisation.",
            "Avoid following links from unsolicited messages even when the URL structure is clean.",
        ]

    return {
        "module": "url",
        "risk_score": score,
        "classification": classification,
        "indicators": indicators,
        "explanation": explanation,
        "precautions": precautions,
        "meta": {
            "host": host,
            "scheme": scheme,
            "port": port,
            "is_ip": is_ip,
            "normalized": candidate,
        },
    }
