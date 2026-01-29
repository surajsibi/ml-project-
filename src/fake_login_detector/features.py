"""
Fake Login Page Detector - Feature Extraction.
DOM/HTML features: external resources, form action, hidden elements, favicon.
"""
import re
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import numpy as np


def _get_domain(url: str) -> str:
    try:
        parsed = urlparse(url)
        netloc = parsed.netloc or ""
        return netloc.lower().split(":")[0]
    except Exception:
        return ""


def extract_html_features(html: str, page_url: str = "") -> np.ndarray:
    """
    Extract numerical features from HTML for fake login page detection.
    page_url: optional base URL of the page (for resolving relative links).
    """
    if not html or not isinstance(html, str):
        html = ""
    base_domain = _get_domain(page_url) if page_url else ""

    soup = BeautifulSoup(html, "lxml")
    if not soup:
        soup = BeautifulSoup(html, "html.parser")

    # Count forms
    forms = soup.find_all("form")
    num_forms = len(forms)

    # Form action: where does submit go?
    form_action_external = 0
    form_action_null = 0
    for form in forms:
        action = form.get("action") or ""
        if not action or action.strip() in ("#", ""):
            form_action_null += 1
        else:
            action_url = urljoin(page_url or "http://example.com/", action)
            action_domain = _get_domain(action_url)
            if action_domain and action_domain != base_domain:
                form_action_external += 1
    form_action_external_ratio = form_action_external / num_forms if num_forms else 0
    form_action_null_ratio = form_action_null / num_forms if num_forms else 0

    # All links
    links = soup.find_all("a", href=True)
    total_links = len(links)
    null_links = sum(1 for a in links if (a.get("href") or "").strip() in ("", "#"))
    external_links = 0
    for a in links:
        href = a.get("href") or ""
        if href.startswith("http") or href.startswith("//"):
            try:
                link_domain = _get_domain(href if href.startswith("http") else "https:" + href)
                if link_domain and link_domain != base_domain:
                    external_links += 1
            except Exception:
                pass
    null_link_ratio = null_links / total_links if total_links else 0
    external_link_ratio = external_links / total_links if total_links else 0

    # Scripts: internal vs external
    scripts = soup.find_all("script", src=True)
    total_scripts = len(scripts)
    external_scripts = 0
    for s in scripts:
        src = s.get("src") or ""
        if src.startswith("http") or src.startswith("//"):
            try:
                script_domain = _get_domain(src if src.startswith("http") else "https:" + src)
                if script_domain and script_domain != base_domain:
                    external_scripts += 1
            except Exception:
                pass
    external_script_ratio = external_scripts / total_scripts if total_scripts else 0

    # Images: external (e.g. fake PayPal loading images from paypalobjects.com is OK; from other domain suspicious in clone)
    imgs = soup.find_all("img", src=True)
    total_imgs = len(imgs)
    external_imgs = 0
    for img in imgs:
        src = img.get("src") or ""
        if src.startswith("http") or src.startswith("//"):
            try:
                img_domain = _get_domain(src if src.startswith("http") else "https:" + src)
                if img_domain and img_domain != base_domain:
                    external_imgs += 1
            except Exception:
                pass
    external_img_ratio = external_imgs / total_imgs if total_imgs else 0

    # Hidden inputs (often used for tracking / CSRF; many can be suspicious)
    hidden = soup.find_all("input", type="hidden") + soup.find_all("input", {"type": "hidden"})
    num_hidden = len(hidden)

    # iframes (invisible iframes = red flag)
    iframes = soup.find_all("iframe")
    num_iframes = len(iframes)
    invisible_iframe = 0
    for ifr in iframes:
        style = ifr.get("style") or ""
        width = ifr.get("width") or ""
        height = ifr.get("height") or ""
        if "display:none" in style or "visibility:hidden" in style or width == "0" or height == "0":
            invisible_iframe += 1

    # Password inputs (login page should have at least one)
    password_inputs = soup.find_all("input", type=re.compile(r"password", re.I))
    num_password_inputs = len(password_inputs)

    # Favicon: from different domain?
    favicon_external = 0
    for link in soup.find_all("link", rel=re.compile(r"icon", re.I)):
        href = link.get("href") or ""
        if href:
            try:
                favicon_url = urljoin(page_url or "http://example.com/", href)
                fav_domain = _get_domain(favicon_url)
                if fav_domain and base_domain and fav_domain != base_domain:
                    favicon_external = 1
                    break
            except Exception:
                pass

    # Right-click / address bar (often disabled in phishing) - simplified: oncontextmenu
    body = soup.find("body") or soup
    oncontextmenu = 1 if body.get("oncontextmenu") else 0

    features = [
        num_forms,
        form_action_external_ratio,
        form_action_null_ratio,
        null_link_ratio,
        external_link_ratio,
        external_script_ratio,
        external_img_ratio,
        num_hidden,
        num_iframes,
        invisible_iframe,
        num_password_inputs,
        favicon_external,
        oncontextmenu,
        total_links,
        total_scripts,
        total_imgs,
    ]
    return np.array(features, dtype=np.float64)


def get_feature_names():
    return [
        "num_forms",
        "form_action_external_ratio",
        "form_action_null_ratio",
        "null_link_ratio",
        "external_link_ratio",
        "external_script_ratio",
        "external_img_ratio",
        "num_hidden",
        "num_iframes",
        "invisible_iframe",
        "num_password_inputs",
        "favicon_external",
        "oncontextmenu",
        "total_links",
        "total_scripts",
        "total_imgs",
    ]
