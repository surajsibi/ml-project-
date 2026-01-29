"""
Phishing URL Detector - Feature Extraction
Address Bar + Domain features as per SOC methodology.
"""
import re
from urllib.parse import urlparse, parse_qs
import numpy as np

try:
    import tldextract
    HAS_TLD = True
except ImportError:
    HAS_TLD = False

# IP pattern
IPV4_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
)
IPV6_PATTERN = re.compile(r"\[?([0-9a-fA-F:]+)\]?", re.I)


def _is_ip(hostname: str) -> bool:
    if not hostname:
        return False
    hostname = hostname.strip("[]")
    if IPV4_PATTERN.match(hostname):
        return True
    if len(hostname) > 4 and ":" in hostname and IPV6_PATTERN.match(hostname):
        return True
    return False


def _extract_domain_parts(url: str):
    try:
        parsed = urlparse(url)
        netloc = parsed.netloc or parsed.path.split("/")[0]
        if "@" in netloc:
            netloc = netloc.split("@")[-1]
        if HAS_TLD:
            ext = tldextract.extract(netloc)
            return ext.subdomain, ext.domain, ext.suffix
        # Fallback: simple split
        parts = netloc.split(".")
        if len(parts) >= 2:
            return ".".join(parts[:-2]) or None, parts[-2], parts[-1]
        return None, netloc, ""
    except Exception:
        return None, "", ""


def extract_url_features(url: str) -> np.ndarray:
    """
    Extract numerical features from a URL for phishing detection.
    Returns a 1D array of features for one sample.
    """
    if not url or not isinstance(url, str):
        url = ""
    url = url.strip()

    parsed = urlparse(url)
    netloc = parsed.netloc or ""
    path = parsed.path or ""
    query = parsed.query or ""
    full_path = path + ("?" + query if query else "")

    # --- Address Bar Features ---
    url_length = len(url)
    # Suspicious length threshold (e.g. > 54 chars often used in papers)
    long_url = 1 if url_length > 54 else 0

    # Use of @ (userinfo - often used in phishing)
    at_symbol = 1 if "@" in url else 0

    # Redirection with //
    double_slash_redirect = 1 if "//" in url.replace("://", "") else 0

    # Hyphen in domain (typo-squatting)
    hyphen_in_domain = 1 if "-" in netloc else 0

    # Multiple subdomains
    subdomain, domain, suffix = _extract_domain_parts(url)
    subdomain_count = len([p for p in (subdomain or "").split(".") if p]) if subdomain else 0
    multiple_subdomains = 1 if subdomain_count > 1 else 0

    # IP as hostname (suspicious)
    host_for_ip = netloc.split(":")[0] if ":" in netloc else netloc
    has_ip = 1 if _is_ip(host_for_ip) else 0

    # HTTPS
    has_https = 1 if parsed.scheme.lower() == "https" else 0

    # Non-standard port in URL
    port_in_url = 1 if ":" in netloc and netloc.split(":")[-1].isdigit() else 0

    # Number of dots in host
    dots_in_host = netloc.count(".")

    # Length of host
    host_length = len(netloc)

    # Number of query parameters
    num_query_params = len(parse_qs(query)) if query else 0

    # Suspicious TLD / long TLD (e.g. .xyz, .tk)
    suspicious_tlds = {".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".work", ".click"}
    tld = "." + suffix if suffix else ""
    suspicious_tld = 1 if tld.lower() in suspicious_tlds else 0

    # Shortening (common in phishing)
    shorteners = ("bit.ly", "tinyurl", "t.co", "goo.gl", "ow.ly", "is.gd")
    is_shortener = 1 if any(s in netloc.lower() for s in shorteners) else 0

    features = [
        url_length,
        long_url,
        at_symbol,
        double_slash_redirect,
        hyphen_in_domain,
        multiple_subdomains,
        has_ip,
        has_https,
        port_in_url,
        dots_in_host,
        host_length,
        num_query_params,
        suspicious_tld,
        is_shortener,
    ]
    return np.array(features, dtype=np.float64)


def get_feature_names():
    """Return list of feature names for interpretability."""
    return [
        "url_length",
        "long_url",
        "at_symbol",
        "double_slash_redirect",
        "hyphen_in_domain",
        "multiple_subdomains",
        "has_ip",
        "has_https",
        "port_in_url",
        "dots_in_host",
        "host_length",
        "num_query_params",
        "suspicious_tld",
        "is_shortener",
    ]
