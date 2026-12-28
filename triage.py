"""Phishing email triage: read a .eml file and summarize what an analyst checks first.

Usage:
    python triage.py samples/device_code_lure.eml
    python triage.py samples/device_code_lure.eml --json
"""
import argparse
import hashlib
import json
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path

try:
    import yara
except ImportError:  # The parser still works without YARA installed.
    yara = None

RULES_FILE = Path(__file__).parent / "rules" / "phishing.yar"
URL_PATTERN = re.compile(r"https?://[^\s\"'<>)]+", re.IGNORECASE)


def load_email(path):
    """Parse the raw file into a Python email object."""
    with open(path, "rb") as f:
        return BytesParser(policy=policy.default).parse(f)


def get_domain(header_value):
    """Return the domain from a header like 'IT Help <it@corp.example>'."""
    address = parseaddr(str(header_value or ""))[1]
    return address.rpartition("@")[2].lower()


def get_auth_results(msg):
    """Read the SPF, DKIM and DMARC verdicts recorded by the receiving server."""
    # Only trust the top header: lower ones may have been added by the sender.
    header = str(msg.get("Authentication-Results", ""))
    results = {}
    for check in ("spf", "dkim", "dmarc"):
        match = re.search(rf"\b{check}=(\w+)", header, re.IGNORECASE)
        results[check] = match.group(1).lower() if match else "missing"
    return results


def get_parts(msg):
    """Split the email into body text and attachments, decoding base64 for us."""
    bodies, attachments = [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        data = part.get_payload(decode=True) or b""
        name = part.get_filename()
        if name:
            attachments.append({"name": name, "data": data})
        elif part.get_content_maintype() == "text":
            bodies.append(data)
    return bodies, attachments


def defang(url):
    """Make a URL unclickable so it is safe to paste into a ticket."""
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


def get_urls(chunks):
    """Find unique URLs in the bodies and attachments."""
    urls = set()
    for data in chunks:
        text = data.decode("utf-8", errors="replace")
        urls.update(u.rstrip(".,;") for u in URL_PATTERN.findall(text))
    return sorted(urls)


def run_yara(chunks):
    """Scan each decoded part. Returns None if YARA is not installed."""
    if yara is None:
        return None
    rules = yara.compile(filepath=str(RULES_FILE))
    return sorted({m.rule for data in chunks for m in rules.match(data=data)})


def triage(path):
    """Run every check and return the findings as a dictionary."""
    msg = load_email(path)
    bodies, attachments = get_parts(msg)
    chunks = bodies + [a["data"] for a in attachments]
    from_domain = get_domain(msg["From"])
    reply_domain = get_domain(msg["Reply-To"])
    auth = get_auth_results(msg)

    flags = [f"{k.upper()} result: {v}" for k, v in auth.items() if v != "pass"]
    if reply_domain and reply_domain != from_domain:
        flags.append(f"Reply-To domain ({reply_domain}) differs from From ({from_domain})")

    return {
        "file": Path(path).name,
        "subject": str(msg["Subject"] or ""),
        "from": str(msg["From"] or ""),
        "reply_to": str(msg["Reply-To"] or ""),
        "authentication": auth,
        "urls": [defang(u) for u in get_urls(chunks)],
        "attachments": [
            {"name": a["name"], "size": len(a["data"]),
             "sha256": hashlib.sha256(a["data"]).hexdigest()}
            for a in attachments
        ],
        "header_flags": flags,
        "yara_matches": run_yara(chunks),
    }


def print_report(r):
    print(f"\n=== {r['file']} ===")
    print(f"Subject:  {r['subject']}\nFrom:     {r['from']}")
    if r["reply_to"]:
        print(f"Reply-To: {r['reply_to']}")
    print("Auth:     " + ", ".join(f"{k}={v}" for k, v in r["authentication"].items()))
    for title, items in (("Header flags", r["header_flags"]), ("URLs", r["urls"])):
        print(f"{title}:")
        for item in items or ["none"]:
            print(f"  - {item}")
    print("Attachments:")
    for a in r["attachments"]:
        print(f"  - {a['name']} ({a['size']} bytes)\n    SHA256 {a['sha256']}")
    if not r["attachments"]:
        print("  - none")
    print("YARA matches:")
    if r["yara_matches"] is None:
        print("  - skipped (run: pip install yara-python)")
    else:
        for name in r["yara_matches"] or ["none"]:
            print(f"  - {name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Triage a suspicious .eml file")
    parser.add_argument("files", nargs="+", help="one or more .eml files")
    parser.add_argument("--json", action="store_true", help="output JSON")
    args = parser.parse_args()
    reports = [triage(f) for f in args.files]
    if args.json:
        print(json.dumps(reports, indent=2))
    else:
        for report in reports:
            print_report(report)
