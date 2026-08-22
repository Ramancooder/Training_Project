from flask import Flask, render_template, request
from urllib.parse import urlparse, unquote
from difflib import SequenceMatcher
import ipaddress
import hmac
import os
import re
import sqlite3
import unicodedata
from datetime import datetime, timezone
from pathlib import Path


# ---------------------------------------------------------
# FLASK APPLICATION
# ---------------------------------------------------------

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024


# ---------------------------------------------------------
# DATABASE CONFIGURATION
# ---------------------------------------------------------

# Store the SQLite database inside Flask's instance directory.
# This directory is ignored by Git using instance/ in .gitignore.
INSTANCE_DIR = Path(app.instance_path)
INSTANCE_DIR.mkdir(parents=True, exist_ok=True)

# Set PHISHGUARD_DATABASE to a mounted persistent-disk path when deploying.
# The default keeps local development data inside Flask's instance folder.
DATABASE_ENV = os.environ.get("PHISHGUARD_DATABASE", "").strip()
DATABASE = (
    Path(DATABASE_ENV).expanduser()
    if DATABASE_ENV
    else INSTANCE_DIR / "phishguard.db"
)
DATABASE.parent.mkdir(parents=True, exist_ok=True)

RULE_VERSION = "2.0"
MAX_URL_LENGTH = 4000
# When configured, this protects JSON API endpoints that can write/read history.
# The browser dashboard remains unaffected.
PHISHGUARD_API_KEY = os.environ.get("PHISHGUARD_API_KEY", "").strip()


# ---------------------------------------------------------
# SECURITY CONFIGURATION
# ---------------------------------------------------------

SUSPICIOUS_WORDS = {
    "account",
    "verify",
    "verification",
    "login",
    "signin",
    "sign-in",
    "password",
    "secure",
    "update",
    "confirm",
    "banking",
    "wallet",
    "suspended",
    "urgent",
    "payment",
    "gift",
    "prize",
    "recover",
}


SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "buff.ly",
    "ow.ly",
    "rebrand.ly",
    "cutt.ly",
    "shorturl.at",
}


TRUSTED_BRANDS = {
    "google": ["google.com"],
    "microsoft": [
        "microsoft.com",
        "live.com",
        "outlook.com",
    ],
    "paypal": ["paypal.com"],
    "amazon": [
        "amazon.com",
        "amazon.in",
    ],
    "apple": ["apple.com"],
    "facebook": ["facebook.com"],
    "instagram": ["instagram.com"],
    "linkedin": ["linkedin.com"],
    "github": ["github.com"],
    "netflix": ["netflix.com"],
}


COMMON_PORTS = {80, 443}


# ---------------------------------------------------------
# DATABASE
# ---------------------------------------------------------

def get_db():
    """
    Create and return a SQLite database connection.
    Rows can be accessed using column names.
    """
    conn = sqlite3.connect(str(DATABASE), timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def init_db():
    """
    Create the scan_history table if it does not already exist.

    IMPORTANT:
    This function is called during application startup so that
    Gunicorn/Render also initializes the database.
    """
    conn = get_db()

    # WAL improves read/write coexistence for the dashboard and API.
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            input_url TEXT NOT NULL,
            normalized_url TEXT NOT NULL,
            hostname TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            finding_count INTEGER NOT NULL,
            scanned_at TEXT NOT NULL
        )
        """
    )

    conn.commit()
    conn.close()


def save_scan(report):
    """
    Save a successfully analyzed URL to the scan history.
    """
    conn = get_db()

    conn.execute(
        """
        INSERT INTO scan_history (
            input_url,
            normalized_url,
            hostname,
            risk_score,
            risk_level,
            finding_count,
            scanned_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            report["input_url"],
            report["normalized_url"],
            report["hostname"],
            report["risk_score"],
            report["risk_level"],
            report["finding_count"],
            datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        ),
    )

    conn.commit()
    conn.close()


def get_history(limit=10):
    """
    Return the latest scan history records.
    """
    conn = get_db()

    rows = conn.execute(
        """
        SELECT
            id,
            input_url,
            normalized_url,
            hostname,
            risk_score,
            risk_level,
            finding_count,
            scanned_at
        FROM scan_history
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()

    conn.close()

    return rows


# ---------------------------------------------------------
# INITIALIZE DATABASE
# ---------------------------------------------------------

# IMPORTANT:
# This must NOT be placed only inside:
#
# if __name__ == "__main__":
#
# because Render uses Gunicorn, which imports this module
# instead of executing it as the main script.
init_db()


# ---------------------------------------------------------
# URL VALIDATION
# ---------------------------------------------------------

def validate_hostname(hostname):
    """
    Validate a normal DNS hostname.

    IP addresses are handled separately.

    Single-label hostnames such as 'google' or '787b'
    are rejected because PhishGuard is intended to analyze
    web URLs rather than local hostnames.
    """

    if not hostname:
        raise ValueError(
            "Could not find a valid hostname in that URL."
        )

    hostname = hostname.rstrip(".")

    # Convert Unicode labels to their ASCII IDNA representation for
    # DNS-length and label-syntax validation. Keep the original Unicode
    # hostname elsewhere so the report can explain internationalized names.
    try:
        ascii_hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("The hostname contains an invalid internationalized label.") from exc

    # Maximum DNS hostname length is measured on the encoded form.
    if len(ascii_hostname) > 253:
        raise ValueError("The hostname is too long.")

    # Check whether this is an IP address.
    try:
        ipaddress.ip_address(ascii_hostname)
        return
    except ValueError:
        pass

    # PhishGuard expects normal web domains.
    if "." not in ascii_hostname:
        raise ValueError(
            "Invalid URL. Enter a complete domain such as "
            "https://example.com."
        )

    labels = ascii_hostname.split(".")

    # Every label must contain something.
    if any(not label for label in labels):
        raise ValueError(
            "The hostname contains an empty domain label."
        )

    for label in labels:

        # Maximum label length
        if len(label) > 63:
            raise ValueError(
                "A hostname label is too long."
            )

        # DNS hostnames cannot contain underscores.
        if "_" in label:
            raise ValueError(
                "The hostname contains an invalid '_' character."
            )

        # Labels must begin with an alphanumeric character.
        if not re.match(r"^[A-Za-z0-9]", label):
            raise ValueError(
                "The hostname contains an invalid label."
            )

        # Labels must end with an alphanumeric character.
        if not re.search(r"[A-Za-z0-9]$", label):
            raise ValueError(
                "The hostname contains an invalid label."
            )

        # Only letters, digits and hyphens are allowed.
        if not re.match(r"^[A-Za-z0-9-]+$", label):
            raise ValueError(
                "The hostname contains invalid characters."
            )


def normalize_url(raw_url):
    """
    Normalize and strictly validate the submitted URL.

    A scheme is added when omitted, but the hostname must
    still be a valid web domain or IP address.
    """

    if not isinstance(raw_url, str):
        raise ValueError("Enter a URL as text.")

    raw_url = raw_url.strip()

    if not raw_url:
        raise ValueError("Enter a URL to analyze.")

    if len(raw_url) > MAX_URL_LENGTH:
        raise ValueError(
            f"The URL is too long. Keep it under {MAX_URL_LENGTH} characters."
        )

    # Reject spaces.
    if any(ch.isspace() for ch in raw_url):
        raise ValueError("The URL cannot contain spaces.")

    # Reject control characters.
    if any(ord(ch) < 32 for ch in raw_url):
        raise ValueError("The URL contains invalid characters.")

    # Add HTTP only when the user omitted a scheme.
    if not re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*://",
        raw_url,
    ):
        raw_url = "http://" + raw_url

    try:
        parsed = urlparse(raw_url)
    except ValueError:
        raise ValueError("The URL could not be parsed.")

    # Only HTTP and HTTPS are supported.
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError(
            "Only HTTP and HTTPS URLs are supported."
        )

    # Extract hostname safely.
    try:
        hostname = parsed.hostname
    except ValueError:
        raise ValueError(
            "The URL contains an invalid hostname."
        )

    if not hostname:
        raise ValueError(
            "Could not find a valid hostname in that URL."
        )

    hostname = hostname.rstrip(".").lower()

    # Validate hostname.
    validate_hostname(hostname)

    # Validate port.
    try:
        _ = parsed.port
    except ValueError:
        raise ValueError(
            "The URL contains an invalid port."
        )

    return raw_url, parsed


# ---------------------------------------------------------
# REGISTERED DOMAIN
# ---------------------------------------------------------

def get_registered_domain(hostname):
    """
    Best-effort registered-domain extraction without external
    dependencies.

    For production-grade public suffix handling, a package such
    as tldextract can be used.
    """

    host = hostname.rstrip(".").lower()

    # IP address
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass

    labels = [
        part for part in host.split(".")
        if part
    ]

    if len(labels) <= 2:
        return host

    common_two_level = {
        "co.uk",
        "org.uk",
        "ac.uk",
        "com.au",
        "net.au",
        "co.in",
        "firm.in",
        "net.in",
        "org.in",
        "com.br",
    }

    suffix2 = ".".join(labels[-2:])

    if suffix2 in common_two_level and len(labels) >= 3:
        return ".".join(labels[-3:])

    return ".".join(labels[-2:])


# ---------------------------------------------------------
# ADDITIONAL HOSTNAME ANALYSIS
# ---------------------------------------------------------

def get_ascii_hostname(hostname):
    """Return a hostname's IDNA ASCII form, or raise a clear validation error."""
    try:
        return hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("The hostname contains an invalid internationalized label.") from exc


def get_hostname_scripts(hostname):
    """Return broad Unicode scripts used by letters in a hostname."""
    scripts = set()
    for character in hostname:
        if not character.isalpha():
            continue
        character_name = unicodedata.name(character, "")
        for script in ("LATIN", "CYRILLIC", "GREEK"):
            if script in character_name:
                scripts.add(script)
                break
    return scripts


CONFUSABLE_CHARACTERS = str.maketrans({
    # Common digit substitutions used in lookalike spellings.
    "0": "o", "1": "l", "3": "e", "5": "s", "7": "t",
    # Selected Cyrillic characters with common Latin visual equivalents.
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "х": "x", "у": "y", "і": "i", "ј": "j", "к": "k",
    "м": "m", "т": "t", "в": "b", "н": "h",
    # Selected Greek characters with common Latin visual equivalents.
    "α": "a", "ο": "o", "ρ": "p", "ε": "e", "ι": "i",
    "κ": "k", "ν": "v", "τ": "t", "χ": "x", "υ": "y",
})


def find_brand_lookalike(registered_domain, registered_domain_ascii):
    """
    Find a close or visually confusable spelling of a configured brand.

    This is a conservative heuristic, not proof of impersonation. A small
    mapping covers common digit and Greek/Cyrillic lookalike characters.
    """
    display_label = registered_domain.split(".", 1)[0].casefold()
    ascii_label = registered_domain_ascii.split(".", 1)[0].casefold()
    raw_compact_label = re.sub(r"[-_]", "", display_label)
    compact_label = raw_compact_label.translate(CONFUSABLE_CHARACTERS)

    best_match = None
    for brand in TRUSTED_BRANDS:
        official_label = brand.casefold()
        # Exclude an exact official spelling, but retain substitutions such
        # as paypa1 or a Cyrillic 'a' replacing a Latin 'a'.
        if raw_compact_label == official_label and ascii_label == official_label:
            continue
        if min(len(compact_label), len(official_label)) < 4:
            continue

        similarity = SequenceMatcher(
            None, compact_label, official_label, autojunk=False
        ).ratio()
        if similarity >= 0.84 and (
            best_match is None or similarity > best_match["similarity"]
        ):
            best_match = {
                "brand": brand,
                "similarity": round(similarity, 3),
                "domain_label": display_label,
            }

    return best_match


RULE_CATALOG = [
    {"id": "ip-host", "name": "IP address hostname", "points": 20, "severity": "medium"},
    {"id": "http-scheme", "name": "HTTP scheme", "points": 10, "severity": "low"},
    {"id": "at-sign", "name": "At-sign in URL authority", "points": 20, "severity": "high"},
    {"id": "embedded-userinfo", "name": "Embedded user information", "points": 15, "severity": "high"},
    {"id": "punycode", "name": "Punycode hostname", "points": 10, "severity": "medium"},
    {"id": "unicode-idn", "name": "Internationalized hostname", "points": 8, "severity": "medium"},
    {"id": "mixed-script", "name": "Mixed Latin/Greek/Cyrillic scripts", "points": 22, "severity": "high"},
    {"id": "long-url", "name": "Long URL", "points": 8, "severity": "low"},
    {"id": "deep-subdomains", "name": "Multiple subdomain levels", "points": 8, "severity": "low"},
    {"id": "hyphen-host", "name": "Hyphen in hostname", "points": 4, "severity": "low"},
    {"id": "digit-host", "name": "Digits in hostname", "points": 3, "severity": "low"},
    {"id": "nonstandard-port", "name": "Non-standard port", "points": 12, "severity": "medium"},
    {"id": "shortener", "name": "Known URL shortener", "points": 10, "severity": "medium"},
    {"id": "sensitive-words", "name": "Potentially sensitive keywords", "points": "4 per match, capped at 15", "severity": "low"},
    {"id": "brand-impersonation", "name": "Possible brand impersonation", "points": 25, "severity": "high"},
    {"id": "brand-lookalike", "name": "Possible brand lookalike spelling", "points": 25, "severity": "high"},
]


# ---------------------------------------------------------
# URL ANALYSIS
# ---------------------------------------------------------

def analyze_url(raw_url):

    normalized, parsed = normalize_url(raw_url)

    try:
        hostname = (
            parsed.hostname or ""
        ).rstrip(".").lower()
    except ValueError:
        raise ValueError(
            "The URL contains an invalid hostname."
        )

    ascii_hostname = get_ascii_hostname(hostname)
    registered_domain = get_registered_domain(hostname)
    registered_domain_ascii = get_registered_domain(ascii_hostname)

    path_and_query = unquote(
        (parsed.path or "") +
        " " +
        (parsed.query or "")
    ).lower()

    findings = []
    score = 0

    def flag(
        title,
        detail,
        points,
        severity="medium",
    ):
        nonlocal score

        findings.append(
            {
                "title": title,
                "detail": detail,
                "severity": severity,
            }
        )

        score += points

    # -----------------------------------------------------
    # IP ADDRESS
    # -----------------------------------------------------

    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        is_ip = False

    if is_ip:
        flag(
            "IP address used as hostname",
            (
                "The hostname is an IP address rather than "
                "a conventional domain. This can be legitimate, "
                "but deserves review."
            ),
            20,
        )

    # -----------------------------------------------------
    # HTTP
    # -----------------------------------------------------

    if parsed.scheme.lower() == "http":
        flag(
            "HTTP scheme",
            (
                "The URL uses HTTP, which does not encrypt "
                "the connection. HTTPS alone would not prove "
                "a site is trustworthy."
            ),
            10,
            "low",
        )

    # -----------------------------------------------------
    # @ SYMBOL
    # -----------------------------------------------------

    if "@" in parsed.netloc:
        flag(
            "At-sign in authority",
            (
                "The URL contains user-info syntax that can "
                "make the actual hostname confusing. Check "
                "the parsed hostname carefully."
            ),
            20,
            "high",
        )

    if (
        parsed.username is not None
        or parsed.password is not None
    ):
        flag(
            "Embedded user information",
            (
                "User information appears before the @ "
                "separator in the URL authority."
            ),
            15,
            "high",
        )

    # -----------------------------------------------------
    # INTERNATIONALIZED / PUNYCODE HOSTNAME
    # -----------------------------------------------------

    if ascii_hostname != hostname:
        flag(
            "Internationalized hostname",
            (
                "The hostname contains Unicode characters and is encoded "
                "using IDNA for DNS representation. Internationalized "
                "domains can be legitimate, but inspect the spelling carefully."
            ),
            8,
        )
    elif "xn--" in ascii_hostname:
        flag(
            "Punycode hostname",
            (
                "The hostname contains an xn-- label (Punycode). This is "
                "not inherently malicious, but can conceal visually similar characters."
            ),
            10,
        )

    scripts = get_hostname_scripts(hostname)
    if "LATIN" in scripts and ({"CYRILLIC", "GREEK"} & scripts):
        mixed_scripts = sorted(scripts)
        flag(
            "Mixed-script hostname",
            (
                "The hostname combines Latin characters with "
                + " and ".join(script.title() for script in mixed_scripts if script != "LATIN")
                + " characters. Mixed scripts can be used in visual-spoofing domains; "
                "verify the exact Unicode spelling."
            ),
            22,
            "high",
        )

    # -----------------------------------------------------
    # LONG URL
    # -----------------------------------------------------

    if len(normalized) > 100:
        flag(
            "Long URL",
            f"The URL is {len(normalized)} characters long.",
            8,
            "low",
        )

    # -----------------------------------------------------
    # MANY SUBDOMAINS
    # -----------------------------------------------------

    if hostname.count(".") >= 3 and not is_ip:
        flag(
            "Many subdomain levels",
            (
                f"The hostname contains {hostname.count('.')} "
                "dots. Deep subdomains can be legitimate; "
                "inspect the registered domain."
            ),
            8,
            "low",
        )

    # -----------------------------------------------------
    # HYPHEN
    # -----------------------------------------------------

    if "-" in hostname:
        flag(
            "Hyphen in hostname",
            (
                "Hyphens can appear in legitimate domains too; "
                "this is only a weak signal."
            ),
            4,
            "low",
        )

    # -----------------------------------------------------
    # DIGITS
    # -----------------------------------------------------

    if (
        any(ch.isdigit() for ch in hostname)
        and not is_ip
    ):
        flag(
            "Digits in hostname",
            (
                "The hostname includes digits. This is a weak "
                "indicator and is not evidence of phishing by itself."
            ),
            3,
            "low",
        )

    # -----------------------------------------------------
    # PORT
    # -----------------------------------------------------

    try:
        port = parsed.port
    except ValueError:
        port = None

    if (
        port is not None
        and port not in COMMON_PORTS
    ):
        flag(
            "Nonstandard port",
            (
                f"The URL specifies port {port}; verify "
                "that this is expected for the service."
            ),
            12,
        )

    # -----------------------------------------------------
    # URL SHORTENER
    # -----------------------------------------------------

    if registered_domain_ascii in SHORTENER_DOMAINS:
        flag(
            "URL shortener",
            (
                "The hostname matches a known URL-shortening "
                "service, so the final destination may be hidden."
            ),
            10,
        )

    # -----------------------------------------------------
    # SUSPICIOUS WORDS
    # -----------------------------------------------------

    matched_words = sorted(
        word
        for word in SUSPICIOUS_WORDS
        if re.search(
            rf"(?<![a-z0-9])"
            rf"{re.escape(word)}"
            rf"(?![a-z0-9])",
            hostname + " " + path_and_query,
        )
    )

    if matched_words:
        flag(
            "Potentially sensitive keywords",
            (
                "Found: "
                + ", ".join(matched_words)
                + ". These words are common on legitimate "
                "sites too."
            ),
            min(
                15,
                4 * len(matched_words),
            ),
            "low",
        )

    # -----------------------------------------------------
    # BRAND IMPERSONATION
    # -----------------------------------------------------

    brand_hits = []

    for brand, official_domains in TRUSTED_BRANDS.items():

        if brand in hostname and not any(
            registered_domain_ascii == domain
            or registered_domain_ascii.endswith(
                "." + domain
            )
            for domain in official_domains
        ):
            brand_hits.append(brand)

    if brand_hits:
        flag(
            "Possible brand impersonation",
            (
                "Brand name(s) in hostname: "
                + ", ".join(sorted(brand_hits))
                + ". The registered domain does not match "
                "the configured official domains."
            ),
            25,
            "high",
        )

    # -----------------------------------------------------
    # BRAND LOOKALIKE / TYPOSQUATTING PATTERN
    # -----------------------------------------------------

    if not brand_hits:
        lookalike = find_brand_lookalike(
            registered_domain,
            registered_domain_ascii,
        )
        if lookalike:
            flag(
                "Possible brand lookalike spelling",
                (
                    f"The registered domain label '{lookalike['domain_label']}' "
                    f"resembles the configured brand '{lookalike['brand']}' "
                    f"(string similarity: {lookalike['similarity']:.0%}). "
                    "This is a heuristic and may produce false positives."
                ),
                25,
                "high",
            )

    # -----------------------------------------------------
    # FINAL SCORE
    # -----------------------------------------------------

    score = min(score, 100)

    if score >= 50:

        level = "High"

        summary = (
            "Multiple risk indicators were found. "
            "Avoid visiting until independently verified."
        )

    elif score >= 25:

        level = "Medium"

        summary = (
            "Some risk indicators were found. "
            "Verify the domain and destination carefully."
        )

    elif score > 0:

        level = "Low"

        summary = (
            "A few weak indicators were found. "
            "This score is not proof of malicious activity."
        )

    else:

        level = "No obvious indicators"

        summary = (
            "These checks found no configured warning signs. "
            "This does not prove the URL is safe."
        )

    return {
        "input_url": raw_url,
        "normalized_url": normalized,
        "hostname": hostname,
        "hostname_ascii": ascii_hostname,
        "registered_domain": registered_domain,
        "registered_domain_ascii": registered_domain_ascii,
        "scheme": parsed.scheme.lower(),
        "path": parsed.path or "/",
        "risk_score": score,
        "risk_level": level,
        "summary": summary,
        "findings": findings,
        "finding_count": len(findings),
        "url_length": len(normalized),
        "hostname_label_count": len([part for part in hostname.split(".") if part]),
        "rule_version": RULE_VERSION,
        "analysis_scope": "static_url_text",
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


# ---------------------------------------------------------
# ROUTES
# ---------------------------------------------------------


def json_error(message, status_code):
    """Return a consistent JSON API error response."""
    return {"error": message, "status": status_code}, status_code


def get_api_history(limit=10):
    """Return history rows as plain dictionaries for JSON serialization."""
    rows = get_history(limit)
    return [dict(row) for row in rows]


def api_auth_error():
    """Return an authorization error when optional API-key protection is enabled."""
    if not PHISHGUARD_API_KEY:
        return None

    supplied_key = request.headers.get("X-PhishGuard-API-Key", "")
    if not hmac.compare_digest(supplied_key, PHISHGUARD_API_KEY):
        return json_error("A valid X-PhishGuard-API-Key header is required.", 401)
    return None


@app.after_request
def add_security_headers(response):
    """Add baseline browser security headers without breaking inline UI assets."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=()",
    )
    return response


@app.errorhandler(413)
def request_entity_too_large(_error):
    if request.path.startswith("/api/"):
        return json_error("Request body is too large. Maximum request size is 16 KB.", 413)
    return "Request body is too large. Please submit a smaller URL.", 413


@app.route("/", methods=["GET", "POST"])
def index():

    report = None
    error = None
    url_value = ""

    if request.method == "POST":

        url_value = request.form.get(
            "url",
            "",
        )

        try:

            report = analyze_url(url_value)

            # Save only successfully analyzed URLs.
            save_scan(report)

        except ValueError as exc:

            error = str(exc)

        except sqlite3.Error as exc:

            # Database errors should not crash the whole page.
            error = (
                "The scan was completed, but the result "
                "could not be saved to scan history."
            )

            app.logger.exception("Database error while saving scan: %s", exc)

    # Always retrieve history after processing the request.
    try:

        history = get_history(10)

    except sqlite3.Error as exc:

        app.logger.exception("Database error while loading history: %s", exc)
        history = []

    return render_template(
        "index.html",
        report=report,
        error=error,
        url_value=url_value,
        history=history,
    )


@app.route("/api/v1")
def api_index():
    """Small API discovery document for integrations and project demos."""
    return {
        "application": "PhishGuard",
        "api_version": "v1",
        "rule_version": RULE_VERSION,
        "analysis_scope": "static_url_text",
        "authentication": {
            "required": bool(PHISHGUARD_API_KEY),
            "header": "X-PhishGuard-API-Key" if PHISHGUARD_API_KEY else None,
        },
        "endpoints": {
            "scan": {"method": "POST", "path": "/api/v1/scan", "body": {"url": "https://example.com"}},
            "history": {"method": "GET", "path": "/api/v1/history?limit=10"},
            "stats": {"method": "GET", "path": "/api/v1/stats"},
            "rules": {"method": "GET", "path": "/api/v1/rules"},
        },
        "limitations": [
            "No live website fetch or redirect following",
            "No DNS reputation or TLS certificate checks",
            "No page-content or JavaScript inspection",
            "The risk score is heuristic, not a probability",
        ],
    }, 200


@app.route("/api/v1/scan", methods=["POST"])
def api_scan():
    """Analyze a URL through the JSON API and persist successful scans."""
    auth_error = api_auth_error()
    if auth_error:
        return auth_error

    if not request.is_json:
        return json_error("Send JSON with Content-Type: application/json.", 415)

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return json_error("The request body must be a JSON object.", 400)

    submitted_url = payload.get("url")
    if not isinstance(submitted_url, str) or not submitted_url.strip():
        return json_error("The 'url' field is required and must be a non-empty string.", 400)

    try:
        report = analyze_url(submitted_url)
        save_scan(report)
    except ValueError as exc:
        return json_error(str(exc), 400)
    except sqlite3.Error:
        app.logger.exception("Database error while saving API scan")
        return json_error("The URL was analyzed, but the result could not be saved.", 500)

    return {
        "report": report,
        "saved_to_history": True,
    }, 201


@app.route("/api/v1/history")
def api_history():
    """Return the latest stored scans; limit is constrained to 1–50."""
    auth_error = api_auth_error()
    if auth_error:
        return auth_error

    raw_limit = request.args.get("limit", "10")
    try:
        limit = int(raw_limit)
    except (TypeError, ValueError):
        return json_error("The 'limit' parameter must be an integer.", 400)

    if not 1 <= limit <= 50:
        return json_error("The 'limit' parameter must be between 1 and 50.", 400)

    try:
        records = get_api_history(limit)
    except sqlite3.Error:
        app.logger.exception("Database error while reading API history")
        return json_error("Scan history is temporarily unavailable.", 500)

    return {"count": len(records), "records": records}, 200


@app.route("/api/v1/stats")
def api_stats():
    """Return aggregate statistics across all persisted scan records."""
    auth_error = api_auth_error()
    if auth_error:
        return auth_error

    conn = None
    try:
        conn = get_db()
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                ROUND(COALESCE(AVG(risk_score), 0), 2) AS average_score,
                COALESCE(SUM(finding_count), 0) AS total_findings,
                COALESCE(SUM(CASE WHEN risk_level = 'High' THEN 1 ELSE 0 END), 0) AS high_risk,
                COALESCE(SUM(CASE WHEN risk_level = 'Medium' THEN 1 ELSE 0 END), 0) AS medium_risk,
                COALESCE(SUM(CASE WHEN risk_level = 'Low' THEN 1 ELSE 0 END), 0) AS low_risk,
                COALESCE(SUM(CASE WHEN risk_level = 'No obvious indicators' THEN 1 ELSE 0 END), 0) AS no_obvious_indicators,
                MAX(scanned_at) AS latest_scan_at
            FROM scan_history
            """
        ).fetchone()
    except sqlite3.Error:
        app.logger.exception("Database error while calculating API statistics")
        return json_error("Statistics are temporarily unavailable.", 500)
    finally:
        if conn is not None:
            conn.close()

    return dict(row), 200


@app.route("/api/v1/rules")
def api_rules():
    """Publish the configured rule catalogue and scoring bands."""
    auth_error = api_auth_error()
    if auth_error:
        return auth_error

    return {
        "rule_version": RULE_VERSION,
        "score_type": "additive_heuristic_not_probability",
        "risk_bands": [
            {"minimum": 0, "maximum": 0, "label": "No obvious indicators"},
            {"minimum": 1, "maximum": 24, "label": "Low"},
            {"minimum": 25, "maximum": 49, "label": "Medium"},
            {"minimum": 50, "maximum": 100, "label": "High"},
        ],
        "rules": RULE_CATALOG,
    }, 200


@app.route("/health")
def health():
    # Check the database as well as the Flask process before reporting healthy.
    conn = None
    try:
        conn = get_db()
        conn.execute("SELECT 1").fetchone()
    except sqlite3.Error:
        app.logger.exception("Health check failed: database is unavailable")
        return {"status": "degraded", "application": "PhishGuard", "database": "unavailable"}, 503
    finally:
        if conn is not None:
            conn.close()

    return {
        "status": "ok",
        "application": "PhishGuard",
    }, 200


# ---------------------------------------------------------
# LOCAL DEVELOPMENT
# ---------------------------------------------------------

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True,
    )