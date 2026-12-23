"""Build the reviewed website-only audience mode and verify its boundaries."""

import json
from html.parser import HTMLParser
from pathlib import Path
import re
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
BASE = "https://docs.zeno.observer"
PREFIX = "/vaultwarden-eso-provider/"
PROOF = "googlecd800168743a1e13.html"
BING = "EBC08C0B8715398795FFEDE55C8375CA"

INACTIVE = """Audience measurement is currently inactive. This documentation site does
not send page or search activity to the restricted audience collector. Google
Search Console and Bing Webmaster Tools provide separate aggregate search
reports; their ownership proofs do not install visitor tracking."""

ACTIVE = """Zeno Trevisan operates a restricted, self-hosted Matomo service to understand
which public documentation pages are useful. It receives only an approved page
path and, when available, a recognised referring website's hostname. It excludes
query strings, URL fragments, search text, page contents, examples, credentials
and configuration values. The provider running in your Kubernetes cluster is
separate software and sends no vault data to this website's audience service.

Network requests include an IP address and ordinary HTTP user agent. The service
shortens the IP before storage and uses an identifier limited to this website
and day to estimate visits. It uses no analytics cookies or persistent browser
identifier, advertising, replay or identity shared between websites. Visitor
numbers are estimates, not identified people or unique people across days.

Intermediate visit and action records are deleted after completed daily
aggregation, checked hourly, and excluded from recovery backups. Aggregate
reports cover the current month and the preceding 23 months. Recovery copies can
retain aggregates for up to 21 additional days; expired data is removed before
collection resumes after restoration.

Use the footer control to turn statistics off in this browser. Only this site's
objection preference is stored locally. Do Not Track, Global Privacy Control and
failed preference storage stop measurement. Turning statistics off prevents
future observations; it cannot retract a request already received.

The audience service is hosted by Netcup GmbH and requests pass through
Cloudflare. Technical processing follows the providers' applicable data
protection and transfer safeguards; processing is not promised to remain within
one country. See [Cloudflare's privacy policy](https://www.cloudflare.com/privacypolicy/).
This limited processing serves the legitimate interest in understanding and
improving the public documentation, where the GDPR applies. The visible objection
control allows you to object without a consent popup."""


def settings():
    value = json.loads((ROOT / "scripts/audience-config.json").read_text())
    if set(value) != {"enabled", "site", "origins", "paths", "referrers"}:
        raise ValueError("Unexpected audience configuration fields")
    if type(value["enabled"]) is not bool:
        raise ValueError("Audience activation must be explicit")
    if value["site"] != "vaultwarden-eso-provider" or value["origins"] != [BASE]:
        raise ValueError("Audience origin or site identity changed")
    paths = value["paths"]
    if not isinstance(paths, list) or not paths or any(not isinstance(path, str) for path in paths):
        raise ValueError("Audience paths must be an explicit list")
    if len(paths) != len(set(paths)):
        raise ValueError("Audience paths must be present and unique")
    for path in paths:
        if not re.fullmatch(r"/vaultwarden-eso-provider/(?:[a-z0-9-]+/)*", path):
            raise ValueError("Audience path leaves the reviewed documentation scope")
        if path == PREFIX + "privacy/":
            raise ValueError("The privacy route must remain outside measurement")
    hosts = value["referrers"]
    if not isinstance(hosts, list) or any(not isinstance(host, str) for host in hosts):
        raise ValueError("Referrers must be an explicit list")
    if len(hosts) != len(set(hosts)) or any(
        len(host) > 253 or not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}", host)
        for host in hosts
    ):
        raise ValueError("Referrers must be explicit hostnames")
    return value


def on_config(config):
    config.extra["audience_enabled"] = settings()["enabled"]
    return config


def on_page_markdown(markdown, page, **_kwargs):
    if page.file.src_uri == "privacy.md":
        marker = "<!-- audience-notice -->"
        if markdown.count(marker) != 1:
            raise ValueError("Privacy notice marker changed")
        return markdown.replace(marker, ACTIVE if settings()["enabled"] else INACTIVE)
    return markdown


class Scripts(HTMLParser):
    def __init__(self):
        super().__init__()
        self.sources = []

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            self.sources.append(dict(attrs).get("src", ""))


def on_post_build(config):
    value = settings()
    site = Path(config.site_dir)
    (site / "assets/audience-config.js").write_text(
        "export const audienceConfig = " + json.dumps(value, indent=2) + ";\n"
    )
    root = ET.fromstring((site / "sitemap.xml").read_bytes())
    urls = [node.text for node in root.findall(".//{http://www.sitemaps.org/schemas/sitemap/0.9}loc")]
    if any(not url.startswith(BASE + PREFIX) for url in urls):
        raise ValueError("Sitemap authority changed")
    public = {urlsplit(url).path for url in urls} - {PREFIX + "privacy/"}
    if public != set(value["paths"]):
        raise ValueError("Review the audience manifest when public documentation routes change")
    if (site / PROOF).read_text() != "google-site-verification: " + PROOF:
        raise ValueError("Google ownership proof changed")
    count = 0
    for page in site.rglob("*.html"):
        if page.name == PROOF:
            continue
        html = page.read_text()
        parser = Scripts()
        parser.feed(html)
        entries = [src for src in parser.sources if src.endswith("/audience.js")]
        expected = 1 if value["enabled"] and page.name != "404.html" else 0
        if len(entries) != expected:
            raise ValueError(f"{page.relative_to(site)}: unexpected audience entry")
        if page.name != "404.html" and f'content="{BING}"' not in html:
            raise ValueError("Bing ownership proof missing")
        count += 1
    privacy = (site / "privacy/index.html").read_text()
    expected_notice = "self-hosted Matomo" if value["enabled"] else "Audience measurement is currently inactive"
    if expected_notice not in privacy:
        raise ValueError("Published privacy notice does not match the build mode")
    print(f"Audience artifact: {count} HTML pages, {len(public)} allowed paths, enabled={value['enabled']}")
