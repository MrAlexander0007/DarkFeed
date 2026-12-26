#!/usr/bin/env python3
"""
DarkFeed - Daily Dark Web / Data Breach Threat Intel Telegram Bot
By Data Breach Intel

Legitimate, defensive threat-intelligence aggregator. It collects ONLY
public, clearnet sources:
  - Ransomware.live public API (attacker leak-site claims, labelled unverified)
  - Have I Been Pwned public breaches list
  - Security news RSS (BleepingComputer, The Hacker News, DataBreaches.net,
    Krebs, SecurityWeek, Infosecurity, Help Net Security, Dark Reading,
    Recorded Future, CISA)
  - Google News RSS searches (global + India)
  - Hacker News (Algolia API) forum/discussion posts
  - Optional: X (Twitter) recent search if X_BEARER_TOKEN is set
  - Optional: public Telegram channels you list in sources.json (t.me/s/...)
  - Optional: extra forum RSS feeds you list in sources.json

It does NOT crawl .onion sites, private forums, or leaked databases, and it
never downloads, stores, or forwards leaked personal data or credentials.
Onion links found in source data are stripped, never fetched.

Stdlib only. Python 3.10+.

Usage:
  python3 bot.py --dry-run              # build today's digest, print + save report
  python3 bot.py --dry-run --limit 20
  python3 bot.py --search "CompanyName" # search all sources for a company
  python3 bot.py --once                 # send today's new items to Telegram chat
  python3 bot.py --alerts               # hourly check, alert only on new items
  python3 bot.py --serve                # run Telegram bot + daily scheduler
"""

from __future__ import annotations

import argparse
import html as html_lib
import hashlib
import html
import json
import os
import re
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

try:
    from zoneinfo import ZoneInfo
except Exception:  # pragma: no cover
    ZoneInfo = None

BASE = Path(__file__).resolve().parent
SOURCES_FILE = BASE / "sources.json"
SEEN_FILE = BASE / "seen.json"
REPORTS_DIR = BASE / "reports"
VERSION = "1.5.0"
UA = "DarkFeedBot/1.0 (+defensive threat-intel aggregator; public sources only)"


# --------------------------------------------------------------------------- #
# Config (.env, simple KEY=VALUE, no dependency)
# --------------------------------------------------------------------------- #
def load_env() -> dict:
    env = dict(os.environ)
    p = BASE / ".env"
    if p.exists():
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env.setdefault(k.strip(), v.strip().strip('"').strip("'"))
    return env


ENV = load_env()
BOT_TOKEN = ENV.get("TELEGRAM_BOT_TOKEN", "")
CHAT_ID = ENV.get("TELEGRAM_CHAT_ID", "")
CHANNEL_ID = ENV.get("TELEGRAM_CHANNEL_ID", "")  # e.g. @darkfeeddaily
DAILY_TIME = ENV.get("DAILY_TIME", "09:00")          # HH:MM
TIMEZONE = ENV.get("TIMEZONE", "Asia/Kolkata")
X_BEARER = ENV.get("X_BEARER_TOKEN", "")
MAX_ITEMS = int(ENV.get("MAX_ITEMS", "15") or 15)


def tz():
    if ZoneInfo:
        try:
            return ZoneInfo(TIMEZONE)
        except Exception:
            pass
    return timezone(timedelta(hours=5, minutes=30))


def now_local() -> datetime:
    return datetime.now(tz())


# --------------------------------------------------------------------------- #
# HTTP helpers
# --------------------------------------------------------------------------- #
def http_get(url: str, timeout: int = 20, headers: dict | None = None) -> bytes:
    if ".onion" in urllib.parse.urlparse(url).netloc.lower():
        raise ValueError("Refusing to fetch .onion URL")
    h = {"User-Agent": UA, "Accept": "*/*"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(4_000_000)


def http_get_json(url: str, headers: dict | None = None):
    return json.loads(http_get(url, headers=headers).decode("utf-8", "ignore"))


# --------------------------------------------------------------------------- #
# Item model + text cleaning / safety
# --------------------------------------------------------------------------- #
@dataclass
class Item:
    title: str
    company: str
    source: str
    category: str            # Data Breach / Ransomware Claim / Dark Web / News / Forum / Social
    confidence: str          # Confirmed news / Attacker claim - unverified / Social/forum - unverified
    date: str                # ISO date or datetime string
    summary: str
    link: str
    photo: str = ""          # article image / company logo URL
    country: str = ""
    records: str = ""        # e.g. "1,200,000 records" when a source states it
    score: int = 0
    tags: list = field(default_factory=list)

    @property
    def key(self) -> str:
        raw = (self.link or self.title).strip().lower()
        return hashlib.sha256(raw.encode()).hexdigest()[:24]


EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
ONION_RE = re.compile(r"\b[a-z2-7]{16,56}\.onion\b\S*", re.I)
TAG_RE = re.compile(r"<[^>]+>")


def clean_text(s: str, limit: int = 320) -> str:
    if not s:
        return ""
    s = html.unescape(TAG_RE.sub(" ", str(s)))
    s = ONION_RE.sub("[onion link removed]", s)
    s = EMAIL_RE.sub("[email removed]", s)
    s = re.sub(r"\s+", " ", s).strip()
    if len(s) > limit:
        s = s[: limit - 1].rsplit(" ", 1)[0] + "..."
    return s


def safe_link(url: str) -> str:
    url = (url or "").strip()
    if not url or ".onion" in url.lower():
        return ""
    if not url.startswith(("http://", "https://")):
        return ""
    return url


RELEVANT = [
    "data breach", "breach", "ransomware", "leaked", "leak", "dark web",
    "hacked", "hackers stole", "stolen data", "exposed", "extortion",
    "cyberattack", "cyber attack", "compromised", "database for sale",
    "credentials", "infostealer", "threat actor", "claimed responsibility",
]
INDIA_WORDS = ["india", "indian", "mumbai", "delhi", "bengaluru", "bangalore",
               "hyderabad", "chennai", "pune", "kolkata", "aadhaar", "upi",
               "cert-in", "visakhapatnam", "vizag", "maharashtra", "kerala",
               "tamil nadu", "karnataka", "telangana", "andhra pradesh", "gujarat",
               "rajasthan", "punjab", "haryana", "uttar pradesh", "west bengal",
               "bihar", "odisha", "assam", "jaipur", "lucknow", "ahmedabad",
               "gurugram", "noida", "kochi", "nagpur", "sbi", "hdfc", "icici"]
SECTOR_WORDS = {
    "Banking/Payments": ["bank", "payment", "fintech", "card", "upi", "insurance", "finance"],
    "Healthcare": ["hospital", "health", "medical", "patient", "pharma", "clinic"],
    "Government": ["government", "ministry", "municipal", "police", "defence", "defense"],
    "Education": ["university", "school", "college", "student", "education"],
    "Retail/E-commerce": ["retail", "e-commerce", "ecommerce", "shopping", "store"],
    "Telecom": ["telecom", "mobile network", "broadband"],
    "Energy/Utilities": ["energy", "power grid", "utility", "oil", "gas pipeline", "water"],
    "IT/SaaS": ["software", "saas", "cloud", "technology company", "it services"],
}


def classify(text: str) -> str:
    t = text.lower()
    if "ransomware" in t or "extortion" in t:
        return "Ransomware / Extortion"
    if "dark web" in t or "leak site" in t or "forum" in t and "leak" in t:
        return "Dark Web Claim"
    if "breach" in t or "leaked" in t or "exposed" in t or "stolen" in t:
        return "Data Breach"
    return "Cyber Incident"


def has_word(text: str, words) -> bool:
    return any(re.search(r"\b" + re.escape(w) + r"\b", text) for w in words)


def score_item(item: Item) -> Item:
    t = f"{item.title} {item.summary} {item.company} {item.country}".lower()
    score = 10
    tags = []
    if has_word(t, INDIA_WORDS) or item.country.upper() in ("IN", "INDIA"):
        score += 25; tags.append("India")
    sector_hits = [(sector, sum(1 for w in words if re.search(r"\b" + re.escape(w) + r"\b", t)))
                   for sector, words in SECTOR_WORDS.items()]
    sector_hits = [(sec, n) for sec, n in sector_hits if n]
    if sector_hits:
        sector = max(sector_hits, key=lambda x: x[1])[0]
        tags.append(sector)
        if sector in ("Banking/Payments", "Healthcare", "Government", "Energy/Utilities"):
            score += 15
    if "ransomware" in t:
        score += 15; tags.append("Ransomware")
    if item.records:
        score += 15; tags.append("Records stated")
    m = re.search(r"([\d,.]+)\s*(million|billion|gb|tb)\b", t)
    if m:
        score += 15; tags.append(f"Scale: {m.group(0)}")
    if item.confidence.startswith("Confirmed"):
        score += 10
    # Freshness
    try:
        d = datetime.fromisoformat(item.date.replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        age_h = (datetime.now(timezone.utc) - d).total_seconds() / 3600
        if age_h <= 24:
            score += 20
        elif age_h <= 72:
            score += 10
        elif age_h > 24 * 30:
            score -= 25
        elif age_h > 24 * 14:
            score -= 20
        elif age_h > 24 * 7:
            score -= 8
    except Exception:
        pass
    item.score = max(0, min(100, score))
    item.tags = tags
    return item


COMPANY_PATTERNS = [
    r"^(?:cyber ?attack|hack|breach|ransomware attack) on (.{2,60}?)(?:,|:| - |$)",
    r"^(.{2,60}?)\s+(?:cyberattack|cyber attack|data breach|breach|hack)\s*:",
    r"^(.{2,60}?)\s+website hacked\b",
    r"^(.{2,60}?)\s+(?:confirms?|discloses?|reports?|announces?|says?|warns?)\b.*(?:breach|hack|attack|leak)",
    r"^(.{2,60}?)\s+(?:hit by|targeted by|breached|hacked|compromised)\b",
    r"^(?:ransomware (?:group|gang)\s+\S+\s+claims?\s+)(.{2,60}?)(?:\s+breach|\s+attack|$)",
    r"^(.{2,60}?)\s+data breach\b",
    r"^(.{2,60}?)\s+(?:breach|hack)\s+(?:exposes?|leaks?|affects?|impacts?|hits?)\b",
]


def guess_company(title: str) -> str:
    title = clean_text(title, 200)
    for pat in COMPANY_PATTERNS:
        m = re.search(pat, title, re.I)
        if m:
            name = m.group(1).strip(" -:|")
            # Reject sentence fragments
            if 1 <= len(name.split()) <= 6 and not name.lower().startswith(
                ("the ", "a ", "an ", "how ", "why ", "what ", "new ", "hackers")):
                return name
    return "See headline"


# --------------------------------------------------------------------------- #
# Sources
# --------------------------------------------------------------------------- #
DEFAULT_SOURCES = {
    "rss": [
        {"name": "DataBreaches.net", "url": "https://databreaches.net/feed/", "filter": False},
        {"name": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/", "filter": True},
        {"name": "The Hacker News", "url": "https://feeds.feedburner.com/TheHackersNews", "filter": True},
        {"name": "Krebs on Security", "url": "https://krebsonsecurity.com/feed/", "filter": True},
        {"name": "SecurityWeek", "url": "https://www.securityweek.com/feed/", "filter": True},
        {"name": "Infosecurity Magazine", "url": "https://www.infosecurity-magazine.com/rss/news/", "filter": True},
        {"name": "Help Net Security", "url": "https://www.helpnetsecurity.com/feed/", "filter": True},
        {"name": "Dark Reading", "url": "https://www.darkreading.com/rss.xml", "filter": True},
        {"name": "Recorded Future", "url": "https://www.recordedfuture.com/feed", "filter": True},
        {"name": "CISA Advisories", "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml", "filter": True},
        {"name": "The Record", "url": "https://therecord.media/feed", "filter": True},
        {"name": "CyberScoop", "url": "https://cyberscoop.com/feed/", "filter": True},
        {"name": "Security Affairs", "url": "https://securityaffairs.com/feed", "filter": True},
        {"name": "GBHackers", "url": "https://gbhackers.com/feed/", "filter": True},
        {"name": "The Cyber Express", "url": "https://thecyberexpress.com/feed/", "filter": True},
        {"name": "ET CISO", "url": "https://ciso.economictimes.indiatimes.com/rss/topstories", "filter": True},
        {"name": "Inc42", "url": "https://inc42.com/feed/", "filter": True},
        {"name": "YourStory", "url": "https://yourstory.com/feed", "filter": True},
        {"name": "CSO Online", "url": "https://www.csoonline.com/feed/", "filter": True},
        {"name": "Graham Cluley", "url": "https://grahamcluley.com/feed/", "filter": True},
        {"name": "Malwarebytes Blog", "url": "https://www.malwarebytes.com/blog/feed", "filter": True},
        {"name": "ESET WeLiveSecurity", "url": "https://www.welivesecurity.com/en/rss/feed/", "filter": True},
        {"name": "Kaspersky Securelist", "url": "https://securelist.com/feed/", "filter": True},
        {"name": "Unit42", "url": "https://unit42.paloaltonetworks.com/feed/", "filter": True},
        {"name": "Microsoft Security Blog", "url": "https://www.microsoft.com/en-us/security/blog/feed/", "filter": True},
        {"name": "Google News - Breaches", "url": "https://news.google.com/rss/search?q=%22data+breach%22+OR+ransomware+leak+OR+%22dark+web%22+leak&hl=en-IN&gl=IN&ceid=IN:en", "filter": False},
        {"name": "Google News - India Breaches", "url": "https://news.google.com/rss/search?q=India+%22data+breach%22+OR+India+ransomware+OR+India+hacked&hl=en-IN&gl=IN&ceid=IN:en", "filter": False},
    ],
    "forum_rss": [],
    "telegram_channels": [],
    "x_query": '("data breach" OR ransomware OR "leaked database" OR "dark web leak") -is:retweet lang:en',
    "watch_companies": [],
}


def load_sources() -> dict:
    if SOURCES_FILE.exists():
        try:
            data = json.loads(SOURCES_FILE.read_text(encoding="utf-8"))
            merged = dict(DEFAULT_SOURCES)
            merged.update(data)
            return merged
        except Exception as e:
            print(f"[warn] sources.json unreadable ({e}); using defaults", file=sys.stderr)
    return dict(DEFAULT_SOURCES)


def parse_date(s: str) -> str:
    if not s:
        return now_local().date().isoformat()
    s = s.strip()
    try:
        return parsedate_to_datetime(s).astimezone(timezone.utc).isoformat()
    except Exception:
        pass
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).isoformat()
    except Exception:
        return s[:10]


def first_img_from_html(text: str) -> str:
    m = re.search(r'<img[^>]+src=["\']([^"\']+)["\']', text or "", re.I)
    return safe_link(html.unescape(m.group(1))) if m else ""


def fetch_rss(name: str, url: str, do_filter: bool, limit: int = 25) -> list[Item]:
    raw = http_get(url)
    root = ET.fromstring(raw)
    items: list[Item] = []
    # RSS 2.0
    nodes = root.findall(".//item")
    ns = {"atom": "http://www.w3.org/2005/Atom",
          "media": "http://search.yahoo.com/mrss/"}
    if not nodes:  # Atom
        for e in root.findall(".//atom:entry", ns):
            title = clean_text(e.findtext("atom:title", "", ns), 220)
            link_el = e.find("atom:link", ns)
            link = safe_link(link_el.get("href", "") if link_el is not None else "")
            summary = clean_text(e.findtext("atom:summary", "", ns))
            date = parse_date(e.findtext("atom:updated", "", ns) or e.findtext("atom:published", "", ns))
            if title and link:
                items.append(Item(title, guess_company(title), name, classify(title + summary),
                                  "Confirmed news", date, summary, link))
        return filter_items(items, do_filter)[:limit]

    for e in nodes:
        title = clean_text(e.findtext("title", ""), 220)
        if name.startswith("Google News"):
            title = re.split(r"\s+-\s+(?=[^-]{2,40}$)", title)[0].strip()
        link = safe_link(e.findtext("link", ""))
        desc_raw = e.findtext("description", "") or ""
        # content:encoded
        for child in e:
            if child.tag.endswith("encoded") and child.text:
                desc_raw = child.text
                break
        summary = clean_text(desc_raw)
        if name.startswith("Google News"):
            # Google News summary is just the headline + publisher name
            summary = "" if summary.startswith(title[:60]) else summary
        date = parse_date(e.findtext("pubDate", "") or e.findtext("date", ""))
        photo = first_img_from_html(desc_raw)
        if not photo:
            enc = e.find("enclosure")
            if enc is not None and "image" in (enc.get("type") or ""):
                photo = safe_link(enc.get("url", ""))
        if not photo:
            mc = e.find("media:content", ns)
            if mc is not None:
                photo = safe_link(mc.get("url", ""))
        if title and link:
            items.append(Item(title, guess_company(title), name, classify(title + " " + summary),
                              "Confirmed news", date, summary, link, photo=photo))
    return filter_items(items, do_filter)[:limit]


def filter_items(items: list[Item], do_filter: bool) -> list[Item]:
    if not do_filter:
        return items
    out = []
    for it in items:
        t = f"{it.title} {it.summary}".lower()
        if any(k in t for k in RELEVANT):
            out.append(it)
    return out


def fetch_hibp(limit: int = 15) -> list[Item]:
    data = http_get_json("https://haveibeenpwned.com/api/v3/breaches",
                         headers={"Accept": "application/json"})
    data.sort(key=lambda b: b.get("AddedDate", ""), reverse=True)
    items = []
    for b in data[:limit]:
        domain = b.get("Domain", "")
        photo = f"https://logo.clearbit.com/{domain}" if domain else ""
        # HIBP also hosts a logo path; keep clearbit attempt, Telegram falls back to text
        records = f"{int(b.get('PwnCount', 0)):,} records" if b.get("PwnCount") else ""
        items.append(Item(
            title=f"{b.get('Title', b.get('Name',''))} breach added to Have I Been Pwned",
            company=b.get("Title", b.get("Name", "Unknown")),
            source="Have I Been Pwned",
            category="Data Breach",
            confidence="Confirmed news",
            date=parse_date(b.get("AddedDate", "")),
            summary=clean_text(b.get("Description", "")),
            link=f"https://haveibeenpwned.com/PwnedWebsites#{b.get('Name','')}",
            photo=photo, records=records,
            country="",
        ))
        if domain:
            items[-1].summary = (items[-1].summary + f" Domain: {domain}. "
                                 f"Breach date: {b.get('BreachDate','unknown')}.").strip()
    return items


def fetch_ransomware_live(limit: int = 30) -> list[Item]:
    """Attacker leak-site claims via the public ransomware.live API.
    Claims are UNVERIFIED. Onion claim URLs are stripped, never fetched."""
    data = http_get_json("https://api.ransomware.live/v2/recentvictims",
                         headers={"Accept": "application/json"})
    if isinstance(data, dict):
        data = data.get("victims") or data.get("data") or []
    items = []
    for v in data[:limit]:
        victim = clean_text(v.get("victim") or v.get("post_title") or "Unknown victim", 120)
        group = clean_text(v.get("group") or v.get("group_name") or "unknown group", 60)
        country = clean_text(v.get("country") or "", 30)
        date = parse_date(v.get("attackdate") or v.get("discovered") or v.get("date") or "")
        desc = clean_text(v.get("description") or v.get("activity") or "")
        website = clean_text(v.get("website") or v.get("domain") or "", 80)
        photo = f"https://logo.clearbit.com/{website}" if website and "." in website else ""
        summary = desc or f"{group} listed {victim} on its leak site."
        if website:
            summary += f" Website: {website}."
        items.append(Item(
            title=f"{victim} claimed by {group}",
            company=victim, source="Ransomware.live (leak-site tracker)",
            category="Ransomware / Extortion",
            confidence="Attacker claim - unverified",
            date=date, summary=clean_text(summary),
            link="https://www.ransomware.live/",
            photo=photo, country=country,
        ))
    return items


def fetch_hackernews(limit: int = 15) -> list[Item]:
    items = []
    for q in ("data breach", "ransomware leak"):
        url = ("https://hn.algolia.com/api/v1/search_by_date?tags=story&hitsPerPage=10&query="
               + urllib.parse.quote(q))
        data = http_get_json(url)
        for h in data.get("hits", []):
            title = clean_text(h.get("title") or "", 220)
            link = safe_link(h.get("url") or f"https://news.ycombinator.com/item?id={h.get('objectID','')}")
            if not title or not link:
                continue
            items.append(Item(title, guess_company(title), "Hacker News (forum)",
                              classify(title), "Social/forum - unverified",
                              parse_date(h.get("created_at", "")),
                              clean_text(h.get("story_text") or f"Discussion started by {h.get('author','')}."),
                              link))
    return items[:limit]


def fetch_x(query: str, limit: int = 15) -> list[Item]:
    if not X_BEARER:
        return []
    url = ("https://api.x.com/2/tweets/search/recent?max_results=20"
           "&tweet.fields=created_at,public_metrics&expansions=author_id,attachments.media_keys"
           "&media.fields=url,preview_image_url&user.fields=username&query="
           + urllib.parse.quote(query))
    data = http_get_json(url, headers={"Authorization": f"Bearer {X_BEARER}"})
    users = {u["id"]: u.get("username", "") for u in data.get("includes", {}).get("users", [])}
    media = {m["media_key"]: (m.get("url") or m.get("preview_image_url") or "")
             for m in data.get("includes", {}).get("media", [])}
    items = []
    for t in data.get("data", [])[:limit]:
        text = clean_text(t.get("text", ""), 300)
        user = users.get(t.get("author_id"), "")
        photo = ""
        for mk in (t.get("attachments") or {}).get("media_keys", []):
            if media.get(mk):
                photo = safe_link(media[mk]); break
        items.append(Item(
            title=clean_text(text, 140), company=guess_company(text), source=f"X (@{user})" if user else "X",
            category=classify(text), confidence="Social/forum - unverified",
            date=parse_date(t.get("created_at", "")), summary=text,
            link=f"https://x.com/{user}/status/{t.get('id','')}" if user else "https://x.com/",
            photo=photo))
    return items


def fetch_telegram_channel(channel: str, limit: int = 10) -> list[Item]:
    """Public channel preview only (t.me/s/<channel>). No login, no private groups."""
    channel = channel.strip().lstrip("@")
    if not re.fullmatch(r"[A-Za-z0-9_]{3,64}", channel):
        return []
    raw = http_get(f"https://t.me/s/{channel}").decode("utf-8", "ignore")
    blocks = re.findall(r'tgme_widget_message_text[^>]*>(.*?)</div>', raw, re.S)
    links = re.findall(r'href="(https://t\.me/' + re.escape(channel) + r'/\d+)"', raw)
    items = []
    for i, b in enumerate(blocks[-limit:]):
        text = clean_text(b, 300)
        if not text or not any(k in text.lower() for k in RELEVANT):
            continue
        link = links[i] if i < len(links) else f"https://t.me/s/{channel}"
        items.append(Item(clean_text(text, 140), guess_company(text),
                          f"Telegram @{channel}", classify(text),
                          "Social/forum - unverified", now_local().date().isoformat(),
                          text, safe_link(link), photo=first_img_from_html(b)))
    return items


def enrich_photo(item: Item) -> Item:
    """Company/article photo: use feed image, else fetch article og:image."""
    if item.photo or not item.link or "news.google.com" in item.link:
        return item
    try:
        raw = http_get(item.link, timeout=12).decode("utf-8", "ignore")[:300_000]
        m = re.search(r'<meta[^>]+property=["\']og:image["\'][^>]+content=["\']([^"\']+)["\']', raw, re.I) \
            or re.search(r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+property=["\']og:image["\']', raw, re.I)
        if m:
            item.photo = safe_link(html.unescape(m.group(1)))
    except Exception:
        pass
    return item


# --------------------------------------------------------------------------- #
# Collect + digest
# --------------------------------------------------------------------------- #
def collect(search: str = "") -> tuple[list[Item], list[str]]:
    """Returns (items, source_status_lines). One failing source never kills the run."""
    sources = load_sources()
    all_items: list[Item] = []
    status: list[str] = []

    def run(label, fn):
        try:
            got = fn()
            all_items.extend(got)
            status.append(f"{label}: {len(got)} items")
        except Exception as e:
            status.append(f"{label}: FAILED ({type(e).__name__}: {str(e)[:90]})")

    run("Ransomware.live", fetch_ransomware_live)
    run("Have I Been Pwned", fetch_hibp)
    for feed in sources.get("rss", []):
        run(feed["name"], lambda f=feed: fetch_rss(f["name"], f["url"], bool(f.get("filter"))))
    for feed in sources.get("forum_rss", []):
        run(feed.get("name", "Forum"), lambda f=feed: fetch_rss(f.get("name", "Forum"), f["url"], True))
    run("Hacker News forum", fetch_hackernews)
    if X_BEARER:
        run("X search", lambda: fetch_x(sources.get("x_query", DEFAULT_SOURCES["x_query"])))
    else:
        status.append("X search: skipped (set X_BEARER_TOKEN in .env to enable)")
    for ch in sources.get("telegram_channels", []):
        run(f"Telegram @{ch}", lambda c=ch: fetch_telegram_channel(c))

    # Dedup by link/title, score, sort
    seen_keys, deduped = set(), []
    for it in all_items:
        if it.key in seen_keys:
            continue
        seen_keys.add(it.key)
        deduped.append(score_item(it))

    if search:
        q = search.lower()
        deduped = [i for i in deduped if q in f"{i.title} {i.company} {i.summary}".lower()]

    watch = [w.lower() for w in sources.get("watch_companies", [])]
    for it in deduped:
        if watch and any(w in f"{it.title} {it.company}".lower() for w in watch):
            it.score = min(100, it.score + 25)
            it.tags.append("WATCHLIST")

    deduped.sort(key=lambda i: (i.score, i.date), reverse=True)
    # Near-duplicate stories (same incident, different outlets): keep best-scored
    stop = {"the", "a", "an", "of", "on", "in", "to", "for", "and", "after",
            "data", "breach", "hack", "hacked", "cyber", "attack", "cyberattack"}
    def tokens(it):
        title = re.split(r"\s+-\s+", it.title)[0].lower()
        return {w for w in re.findall(r"[a-z0-9]+", title) if w not in stop and len(w) > 2}
    kept, kept_tokens = [], []
    for it in deduped:
        tk = tokens(it)
        dup = False
        for prev_item, prev in zip(kept, kept_tokens):
            if tk and prev and len(tk & prev) / max(1, min(len(tk), len(prev))) >= 0.6:
                dup = True; break
            # Same company, same incident window: one story in the daily top list
            if (it.company not in ("See headline", "Unknown")
                    and it.company.lower() == prev_item.company.lower()
                    and it.date[:10] == prev_item.date[:10]):
                dup = True; break
        if not dup:
            kept.append(it); kept_tokens.append(tk)
    return kept, status


def severity(score: int) -> str:
    return "🔴 High" if score >= 70 else "🟠 Medium" if score >= 45 else "🟡 Low"


def format_item(it: Item, idx: int) -> str:
    esc = lambda x: html_lib.escape(str(x), quote=True)
    date = it.date[:10]
    lines = [
        f"{idx}. {severity(it.score)} <b>[{it.score}/100] {esc(it.title)}</b>",
        f"🏢 Company: {esc(it.company)}" + (f" ({esc(it.country)})" if it.country else ""),
        f"🗂 Type: {esc(it.category)} | 📅  {esc(date)}",
        f"📰 Source: {esc(it.source)} | Confidence: {esc(it.confidence)}",
    ]
    if it.records:
        lines.append(f"🧾 Records: {esc(it.records)}")
    if it.tags:
        lines.append('🏷 ' + esc(', '.join(it.tags)))
    if it.summary:
        lines.append('📝 ' + esc(it.summary))
    if it.link:
        lines.append(f'🔗 <a href="{esc(it.link)}">Open source</a>')
    return "\n".join(lines)



# --- Daily Dark Web style channel format ---------------------------------- #
COUNTRY_FLAGS = {
    "india": "\U0001F1EE\U0001F1F3", "in": "\U0001F1EE\U0001F1F3",
    "united states": "\U0001F1FA\U0001F1F8", "usa": "\U0001F1FA\U0001F1F8",
    "us": "\U0001F1FA\U0001F1F8", "united kingdom": "\U0001F1EC\U0001F1E7",
    "uk": "\U0001F1EC\U0001F1E7", "canada": "\U0001F1E8\U0001F1E6",
    "australia": "\U0001F1E6\U0001F1FA", "germany": "\U0001F1E9\U0001F1EA",
    "france": "\U0001F1EB\U0001F1F7", "italy": "\U0001F1EE\U0001F1F9",
    "spain": "\U0001F1EA\U0001F1F8", "netherlands": "\U0001F1F3\U0001F1F1",
    "singapore": "\U0001F1F8\U0001F1EC", "uae": "\U0001F1E6\U0001F1EA",
    "united arab emirates": "\U0001F1E6\U0001F1EA", "japan": "\U0001F1EF\U0001F1F5",
    "south korea": "\U0001F1F0\U0001F1F7", "brazil": "\U0001F1E7\U0001F1F7",
    "mexico": "\U0001F1F2\U0001F1FD", "south africa": "\U0001F1FF\U0001F1E6",
    "israel": "\U0001F1EE\U0001F1F1", "switzerland": "\U0001F1E8\U0001F1ED",
    "ireland": "\U0001F1EE\U0001F1EA", "sweden": "\U0001F1F8\U0001F1EA",
    "norway": "\U0001F1F3\U0001F1F4", "denmark": "\U0001F1E9\U0001F1F0",
    "finland": "\U0001F1EB\U0001F1EE", "poland": "\U0001F1F5\U0001F1F1",
    "turkey": "\U0001F1F9\U0001F1F7", "indonesia": "\U0001F1EE\U0001F1E9",
    "malaysia": "\U0001F1F2\U0001F1FE", "thailand": "\U0001F1F9\U0001F1ED",
    "philippines": "\U0001F1F5\U0001F1ED", "vietnam": "\U0001F1FB\U0001F1F3",
    "new zealand": "\U0001F1F3\U0001F1FF", "argentina": "\U0001F1E6\U0001F1F7",
    "chile": "\U0001F1E8\U0001F1F1", "colombia": "\U0001F1E8\U0001F1F4",
    "peru": "\U0001F1F5\U0001F1EA", "egypt": "\U0001F1EA\U0001F1EC",
    "nigeria": "\U0001F1F3\U0001F1EC", "kenya": "\U0001F1F0\U0001F1EA",
    "saudi arabia": "\U0001F1F8\U0001F1E6", "qatar": "\U0001F1F6\U0001F1E6",
    "kuwait": "\U0001F1F0\U0001F1FC", "bangladesh": "\U0001F1E7\U0001F1E9",
    "pakistan": "\U0001F1F5\U0001F1F0", "sri lanka": "\U0001F1F1\U0001F1F0",
    "nepal": "\U0001F1F3\U0001F1F5",
}

def country_flag(it) -> str:
    c = (it.country or "").strip().lower()
    if c in COUNTRY_FLAGS:
        return COUNTRY_FLAGS[c]
    text = f"{it.title} {it.summary} {' '.join(it.tags)}".lower()
    if "india" in text or "indian" in text:
        return COUNTRY_FLAGS["india"]
    for name, flag in COUNTRY_FLAGS.items():
        if len(name) > 3 and name in text:
            return flag
    return "\U0001F310"


def hashtags(it: Item) -> str:
    tags = []
    cat = it.category.lower()
    if "ransom" in cat: tags += ["#Ransomware", "#DarkWeb"]
    elif "breach" in cat: tags += ["#DataBreach", "#CyberAttack"]
    elif "dark" in cat or "leak" in cat: tags += ["#DarkWeb", "#DataLeak"]
    else: tags += ["#CyberAttack", "#InfoSec"]
    for t in it.tags:
        slug = "".join(w.capitalize() for w in t.replace("/", " ").replace("-", " ").split())
        if slug and len(slug) > 2:
            tags.append("#" + slug)
    if it.country and it.country.lower() not in ("in",):
        tags.append("#" + "".join(w.capitalize() for w in it.country.split()))
    tags += ["#ThreatIntel", "#DarkFeed"]
    seen, out = set(), []
    for t in tags:
        if t.lower() not in seen:
            seen.add(t.lower()); out.append(t)
    return " ".join(out[:7])

def format_channel_post(it: Item) -> str:
    """Daily Dark Web style: flag + siren + ALL-CAPS headline, prose body."""
    esc = lambda x: html_lib.escape(str(x), quote=True)
    unverified = "unverified" in it.confidence.lower() or "claim" in it.confidence.lower()
    headline = it.title.strip().rstrip(".")
    if unverified and not headline.lower().startswith("alleged"):
        headline = "ALLEGED: " + headline
    metric = ""
    if it.records and it.records.lower() not in headline.lower():
        metric = f" ({it.records})"
    lines = [f"{country_flag(it)} \U0001F6A8 <b>{esc(headline.upper())}{esc(metric.upper())}</b>", ""]
    if it.summary:
        lines.append(esc(it.summary))
        lines.append("")
    profile_bits = []
    if it.company and it.company.lower() not in ("see headline", "unknown"):
        profile_bits.append(it.company)
    if it.country:
        profile_bits.append(it.country)
    sector = [t for t in it.tags if t.lower() not in ("india",)]
    if sector:
        profile_bits.append(", ".join(sector[:3]))
    if profile_bits:
        lines.append(esc(" | ".join(profile_bits)) + f" - {esc(it.category)}, reported {esc(it.date[:10])} via {esc(it.source)}.")
        lines.append("")
    if unverified:
        lines.append("This claim has not been independently verified.")
        lines.append("")
    if it.link:
        lines.append(f'\U0001F517 <a href="{esc(it.link)}">Source</a>')
        lines.append("")
    lines.append(hashtags(it))
    return "\n".join(lines).strip()

def build_digest(items: list[Item], status: list[str], limit: int) -> str:
    today = now_local().strftime("%d %b %Y")
    top = items[:limit]
    india = [i for i in top if "India" in i.tags]
    claims = [i for i in top if i.confidence.startswith("Attacker")]
    header = [
        f"🌑 DarkFeed Daily - {today}",
        f"Data breaches, ransomware leak claims, dark-web & social signals",
        f"Items: {len(top)} shown / {len(items)} collected | India-related: {len(india)} | Attacker claims (unverified): {len(claims)}",
        "⚠️ Attacker/social claims are UNVERIFIED until the company or a regulator confirms.",
        "",
    ]
    body = []
    for n, it in enumerate(top, 1):
        body.append(format_item(it, n))
        body.append("")
    footer = ["- Sources checked -"] + [f"• {s}" for s in status] + [
        "", "DarkFeed by Data Breach Intel | Public sources only. No leaked data is downloaded or shared."]
    return "\n".join(header + body + footer)


def save_report(items: list[Item], status: list[str], digest: str) -> Path:
    REPORTS_DIR.mkdir(exist_ok=True)
    stamp = now_local().strftime("%Y-%m-%d")
    md = REPORTS_DIR / f"darkfeed-{stamp}.md"
    js = REPORTS_DIR / f"darkfeed-{stamp}.json"
    md.write_text(digest + "\n", encoding="utf-8")
    js.write_text(json.dumps({"date": stamp, "sources": status,
                              "items": [asdict(i) for i in items]},
                             indent=2, ensure_ascii=False), encoding="utf-8")
    return md


def load_seen() -> set:
    if SEEN_FILE.exists():
        try:
            return set(json.loads(SEEN_FILE.read_text()))
        except Exception:
            return set()
    return set()


def save_seen(keys: set):
    SEEN_FILE.write_text(json.dumps(sorted(keys)[-5000:]), encoding="utf-8")


# --------------------------------------------------------------------------- #
# Telegram
# --------------------------------------------------------------------------- #
def tg(method: str, payload: dict) -> dict:
    if not BOT_TOKEN:
        raise RuntimeError("TELEGRAM_BOT_TOKEN missing in .env")
    data = json.dumps(payload).encode()
    last_err = None
    for attempt in range(4):
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{BOT_TOKEN}/{method}",
            data=data,
            headers={"Content-Type": "application/json", "User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=35) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            # Surface Telegram's own error description (never the token)
            try:
                detail = json.loads(e.read().decode()).get("description", "")
            except Exception:
                detail = ""
            if e.code not in (429, 500, 502, 503, 504):
                raise RuntimeError(f"Telegram {method} failed: HTTP {e.code} {detail}".strip()) from None
            last_err = RuntimeError(f"Telegram {method} failed: HTTP {e.code} {detail}".strip())
        except (urllib.error.URLError, ConnectionError, TimeoutError, OSError) as e:
            # Transient runner network errors (reset/unreachable) - retry
            last_err = e
        if attempt < 3:
            time.sleep(3 * (attempt + 1))
    raise RuntimeError(f"Telegram {method} failed after retries: {last_err}") from None


def tg_send(chat_id, text: str, parse_html: bool = False):
    for i in range(0, len(text), 3800):
        payload = {"chat_id": chat_id, "text": text[i:i + 3800],
                   "disable_web_page_preview": True}
        if parse_html:
            payload["parse_mode"] = "HTML"
        tg("sendMessage", payload)



def make_alert_card(it: Item) -> Path | None:
    """Generate a company alert card PNG (needs Pillow; optional).
    Used when no article photo/logo is available, so every item has a photo."""
    try:
        from poster import make_poster
        out = BASE / "_alert_card.png"
        return make_poster(it, out)
    except Exception:
        pass
    try:
        from PIL import Image, ImageDraw, ImageFont
    except Exception:
        return None
    W, H = 1200, 630
    img = Image.new("RGB", (W, H), (18, 20, 24))
    d = ImageDraw.Draw(img)
    accent = (220, 53, 69) if it.score >= 70 else (240, 140, 40) if it.score >= 45 else (230, 190, 60)
    d.rectangle([0, 0, 26, H], fill=accent)
    def font(size, bold=False):
        for path in ("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold
                     else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
                     "C:/Windows/Fonts/arialbd.ttf" if bold else "C:/Windows/Fonts/arial.ttf"):
            try:
                return ImageFont.truetype(path, size)
            except Exception:
                continue
        return ImageFont.load_default()
    def wrap(text, fnt, max_w):
        words, lines, cur = text.split(), [], ""
        for w in words:
            trial = (cur + " " + w).strip()
            if d.textlength(trial, font=fnt) <= max_w or not cur:
                cur = trial
            else:
                lines.append(cur); cur = w
        if cur:
            lines.append(cur)
        return lines
    d.text((70, 55), "DARKFEED  |  " + it.category.upper(), font=font(34, True), fill=accent)
    y = 140
    for line in wrap(it.company, font(72, True), W - 140)[:2]:
        d.text((70, y), line, font=font(72, True), fill=(245, 245, 245)); y += 86
    y += 10
    for line in wrap(it.title, font(38), W - 140)[:3]:
        d.text((70, y), line, font=font(38), fill=(200, 205, 212)); y += 50
    d.text((70, H - 95), f"{it.date[:10]}  |  {it.source}  |  Score {it.score}/100",
           font=font(32), fill=(150, 156, 166))
    d.text((70, H - 55), it.confidence, font=font(30, True), fill=accent)
    out = BASE / "_alert_card.png"
    img.save(out)
    return out


def tg_send_photo_file(chat_id, path: Path, caption: str):
    boundary = "----DarkFeedBoundary7MA4YWxkTrZu0gW"
    body = b""
    for name, value in (("chat_id", str(chat_id)), ("caption", caption[:1020]), ("parse_mode", "HTML")):
        body += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\""
                 f"\r\n\r\n{value}\r\n").encode()
    body += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"photo\"; "
             f"filename=\"alert.png\"\r\nContent-Type: image/png\r\n\r\n").encode()
    body += path.read_bytes() + f"\r\n--{boundary}--\r\n".encode()
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{BOT_TOKEN}/sendPhoto", data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}",
                 "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=35) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        # Surface Telegram's own error description (never the token)
        try:
            detail = json.loads(e.read().decode()).get("description", "")
        except Exception:
            detail = ""
        raise RuntimeError(f"Telegram sendPhoto failed: HTTP {e.code} {detail}".strip()) from None


def tg_send_item(chat_id, it: Item, idx: int):
    # Text-only channel post (poster images removed: slow + bad headlines)
    tg_send(chat_id, format_channel_post(it), parse_html=True)


def send_daily(chat_id, force: bool = False) -> int:
    items, status = collect()
    seen = load_seen()
    fresh = items if force else [i for i in items if i.key not in seen]
    top = fresh[:MAX_ITEMS]
    today = now_local().strftime("%d %b %Y")
    if not top:
        tg_send(chat_id, f"🌑 DarkFeed Daily - {today}\nNo new breach/ransomware items since last run.")
        return 0
    tg_send(chat_id, f"🌑 DarkFeed Daily - {today}\n{len(top)} new items "
                     f"({len(items)} collected). Attacker claims are unverified.")
    for n, it in enumerate(top, 1):
        tg_send_item(chat_id, it, n)
        seen.add(it.key)
    save_seen(seen)
    save_report(items, status, build_digest(items, status, MAX_ITEMS))
    return len(top)



def run_alerts(limit: int = 10, min_score: int = 45) -> int:
    """Hourly alert check (for GitHub Actions cron).

    Collects all sources, compares against seen.json, and:
    - first ever run: seeds seen.json with everything collected (no spam),
      saves today's report, sends nothing
    - later runs: only NEW items scoring >= min_score are alerted
      (sent to Telegram if token/chat are configured, otherwise just
      printed + recorded), today's report is refreshed, and seen.json
      is updated with everything collected so nothing alerts twice
    Returns the number of new alert items.
    """
    items, status = collect()
    seen = load_seen()
    first_run = not seen
    fresh = [i for i in items if i.key not in seen and i.score >= min_score]
    fresh = fresh[:limit]

    digest = build_digest(items, status, MAX_ITEMS)
    save_report(items, status, digest)

    # Remember everything collected, not only what we alerted,
    # so older items never surface as "new" in a later hour.
    seen.update(i.key for i in items)
    save_seen(seen)

    if first_run:
        print(f"[alerts] first run: seeded {len(items)} items, no alerts sent")
        return 0
    if not fresh:
        print(f"[alerts] no new items scoring >= {min_score} "
              f"({len(items)} collected)")
        return 0

    print(f"[alerts] {len(fresh)} new item(s):")
    for n, it in enumerate(fresh, 1):
        print(format_item(it, n))
        print()

    if BOT_TOKEN and (CHAT_ID or CHANNEL_ID):
        sent = failed = 0
        targets = [c for c in (CHAT_ID, CHANNEL_ID) if c]
        if CHAT_ID:
            try:
                tg_send(CHAT_ID, f"🚨 DarkFeed hourly alert - {len(fresh)} new item(s)\n"
                                 "Attacker/social claims are unverified.")
            except Exception as e:
                print(f"[alerts] header send failed: {e}")
        for n, it in enumerate(fresh, 1):
            for chat in targets:
                try:
                    tg_send_item(chat, it, n)
                    sent += 1
                except Exception as e:
                    failed += 1
                    print(f"[alerts] send failed for item {n}: {e}")
        print(f"[alerts] sent to Telegram: {sent} ok, {failed} failed")
    else:
        print("[alerts] Telegram not configured - report-only")
    return len(fresh)



def test_telegram() -> int:
    """Send one test message + today's top item to Telegram.
    Verifies TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID without waiting
    for a new hourly alert."""
    if not BOT_TOKEN or not CHAT_ID:
        print("[test] Telegram not configured (token/chat ID missing)")
        return 2
    me = tg("getMe", {})
    username = me.get("result", {}).get("username", "?")
    print(f"[test] bot identity OK: @{username}")
    items, status = collect()
    top = items[0] if items else None
    tg_send(CHAT_ID, "✅ DarkFeed test successful\n"
                     "Hourly dark web / data breach alerts are now live. "
                     "New items scoring 45+ will arrive here every hour check.")
    if top:
        enrich_photo(top)
        tg_send_item(CHAT_ID, top, 1)
        if CHANNEL_ID:
            tg_send_item(CHANNEL_ID, top, 1)
            print(f"[test] also sent top item to channel {CHANNEL_ID}")
    print(f"[test] sent test message + top item to chat ({len(items)} collected)")
    return 0


# --------------------------------------------------------------------------- #
# Photo analysis (user sends a screenshot/photo to the bot)
# --------------------------------------------------------------------------- #
def image_dimensions(data: bytes) -> tuple[int, int, str]:
    if data[:8] == b"\x89PNG\r\n\x1a\n" and len(data) >= 24:
        w, h = struct.unpack(">II", data[16:24])
        return w, h, "PNG"
    if data[:2] == b"\xff\xd8":  # JPEG
        i = 2
        while i < len(data) - 9:
            if data[i] != 0xFF:
                i += 1; continue
            marker = data[i + 1]
            if marker in (0xC0, 0xC1, 0xC2):
                h, w = struct.unpack(">HH", data[i + 5:i + 9])
                return w, h, "JPEG"
            length = struct.unpack(">H", data[i + 2:i + 4])[0]
            i += 2 + length
        return 0, 0, "JPEG"
    if data[:6] in (b"GIF87a", b"GIF89a") and len(data) > 10:
        w, h = struct.unpack("<HH", data[6:10])
        return w, h, "GIF"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return 0, 0, "WEBP"
    return 0, 0, "Unknown"


def analyze_photo_bytes(data: bytes, caption: str = "") -> str:
    w, h, fmt = image_dimensions(data)
    sha = hashlib.sha256(data).hexdigest()
    lines = [
        "🖼 Photo analysis",
        f"Format: {fmt} | Size: {len(data)/1024:.1f} KB" + (f" | {w}x{h}px" if w else ""),
        f"SHA-256: {sha}",
        f"EXIF block present: {'yes' if b'Exif' in data[:65536] else 'no'}",
    ]
    # OCR if tesseract is installed (optional)
    text = ""
    tmp = BASE / "_photo_tmp.img"
    try:
        tmp.write_bytes(data)
        out = subprocess.run(["tesseract", str(tmp), "stdout", "--psm", "6"],
                             capture_output=True, text=True, timeout=30)
        text = out.stdout.strip()
    except Exception:
        lines.append("OCR: tesseract not installed, text extraction skipped.")
    finally:
        tmp.unlink(missing_ok=True)

    haystack = f"{caption}\n{text}"
    if text:
        lines.append(f"\n📝 Text found (OCR):\n{clean_text(text, 900)}")
    domains = sorted(set(re.findall(r"\b(?:[a-z0-9-]+\.)+(?:com|in|net|org|io|co|gov|edu)\b",
                                     haystack.lower())))
    if domains:
        lines.append("🌐 Domains mentioned: " + ", ".join(domains[:12]))
    keywords = [k for k in RELEVANT + ["password", "database", "for sale", "btc", "bitcoin", "telegram"]
                if k in haystack.lower()]
    if keywords:
        lines.append("🚨 Risk keywords: " + ", ".join(sorted(set(keywords))))
        lines.append("Verdict: looks breach/leak-related. Verify with the company / "
                     "CERT-In / reputable news before sharing. Do not download or forward leaked data.")
    else:
        lines.append("Verdict: no breach/leak keywords found in caption/OCR text.")
    if ".onion" in haystack.lower():
        lines.append("⚠️ An .onion address appears in the image. DarkFeed does not visit onion sites.")
    return "\n".join(lines)


def analyze_url(url: str) -> str:
    url = safe_link(url)
    if not url:
        return "Send a valid https:// link (onion links are not visited)."
    raw = http_get(url, timeout=15).decode("utf-8", "ignore")[:400_000]
    def meta(prop):
        m = re.search(rf'<meta[^>]+property=["\']{prop}["\'][^>]+content=["\']([^"\']+)["\']', raw, re.I) \
            or re.search(rf'<meta[^>]+content=["\']([^"\']+)["\'][^>]+property=["\']{prop}["\']', raw, re.I)
        return html.unescape(m.group(1)) if m else ""
    title_m = re.search(r"<title[^>]*>(.*?)</title>", raw, re.I | re.S)
    title = clean_text(meta("og:title") or (title_m.group(1) if title_m else ""), 220)
    desc = clean_text(meta("og:description"))
    image = safe_link(meta("og:image"))
    domain = urllib.parse.urlparse(url).netloc
    return "\n".join(filter(None, [
        "🔎 Link analysis",
        f"Domain: {domain}",
        f"Title: {title}",
        f"Company guess: {guess_company(title)}",
        f"Type: {classify(title + ' ' + desc)}",
        f"Summary: {desc}" if desc else "",
        f"Photo: {image}" if image else "Photo: none found (og:image missing)",
        f"Link: {url}",
    ]))


# --------------------------------------------------------------------------- #
# Bot polling + scheduler
# --------------------------------------------------------------------------- #
HELP = """🌑 DarkFeed Bot - daily dark web / data breach intel
Commands:
/today - today's top breaches & ransomware claims (with company photo)
/breaches - latest confirmed breaches (Have I Been Pwned + news)
/ransomware - latest ransomware leak-site claims (unverified)
/india - India-related items only
/search <company> - search all sources for a company
/sources - sources checked + status
/analyze <url> - analyze a news/forum link (title, company, photo)
Send me a photo/screenshot - I analyze format, hash, OCR text, domains & risk keywords.
/help - this message

Public sources only. No leaked data, no onion crawling, no credentials."""


def handle_message(msg: dict):
    chat_id = msg["chat"]["id"]
    text = (msg.get("text") or "").strip()
    caption = (msg.get("caption") or "").strip()

    if msg.get("photo"):
        try:
            file_id = msg["photo"][-1]["file_id"]
            info = tg("getFile", {"file_id": file_id})
            path = info["result"]["file_path"]
            data = http_get(f"https://api.telegram.org/file/bot{BOT_TOKEN}/{path}", timeout=30)
            tg_send(chat_id, analyze_photo_bytes(data, caption))
        except Exception as e:
            tg_send(chat_id, f"Photo analysis failed: {e}")
        return

    cmd = text.split()[0].lower().split("@")[0] if text.startswith("/") else ""
    arg = text[len(cmd):].strip() if cmd else text

    try:
        if cmd in ("/start", "/help"):
            tg_send(chat_id, HELP)
        elif cmd in ("/today", "/daily"):
            send_daily(chat_id, force=True)
        elif cmd in ("/breaches", "/ransomware", "/india"):
            items, status = collect()
            if cmd == "/breaches":
                items = [i for i in items if i.category == "Data Breach"]
            elif cmd == "/ransomware":
                items = [i for i in items if "Ransomware" in i.category]
            else:
                items = [i for i in items if "India" in i.tags]
            top = items[:10]
            if not top:
                tg_send(chat_id, "No matching items in the latest collection.")
            for n, it in enumerate(top, 1):
                tg_send_item(chat_id, it, n)
        elif cmd == "/search":
            if not arg:
                tg_send(chat_id, "Usage: /search <company name>")
            else:
                items, _ = collect(search=arg)
                if not items:
                    tg_send(chat_id, f"No recent public items found for '{arg}'.")
                for n, it in enumerate(items[:10], 1):
                    tg_send_item(chat_id, it, n)
        elif cmd == "/sources":
            items, status = collect()
            tg_send(chat_id, "📰 Sources checked:\n" + "\n".join(f"• {s}" for s in status)
                    + f"\n\nTotal collected: {len(items)}")
        elif cmd == "/analyze":
            tg_send(chat_id, analyze_url(arg))
        elif text:
            tg_send(chat_id, HELP)
    except Exception as e:
        tg_send(chat_id, f"Error: {type(e).__name__}: {str(e)[:200]}")


def scheduler_thread():
    """Send the daily digest once a day at DAILY_TIME (TIMEZONE) to CHAT_ID."""
    last_sent = ""
    while True:
        try:
            hh, mm = (int(x) for x in DAILY_TIME.split(":"))
            n = now_local()
            today = n.date().isoformat()
            if CHAT_ID and n.hour == hh and n.minute >= mm and last_sent != today:
                send_daily(CHAT_ID)
                last_sent = today
        except Exception as e:
            print(f"[scheduler] {e}", file=sys.stderr)
        time.sleep(30)


def serve():
    if not BOT_TOKEN:
        print("TELEGRAM_BOT_TOKEN missing. Copy .env.example to .env and fill it "
              "(token stays in .env, never paste it in chat).", file=sys.stderr)
        return 2
    me = tg("getMe", {})
    print(f"DarkFeed v{VERSION} running as @{me['result'].get('username','?')} "
          f"| daily {DAILY_TIME} {TIMEZONE} -> chat {CHAT_ID or '(not set)'}")
    threading.Thread(target=scheduler_thread, daemon=True).start()
    offset = 0
    while True:
        try:
            updates = tg("getUpdates", {"offset": offset, "timeout": 30})
            for u in updates.get("result", []):
                offset = u["update_id"] + 1
                if "message" in u:
                    handle_message(u["message"])
        except KeyboardInterrupt:
            print("Stopped.")
            return 0
        except Exception as e:
            print(f"[poll] {e}", file=sys.stderr)
            time.sleep(5)



WELCOME_POST = """\U0001F319 <b>WELCOME TO DARKFEED</b> \U0001F6A8

Your daily dose from the dark side - data breaches, ransomware leak claims and dark-web signals, checked <b>every hour</b> from 27+ public sources.

\U0001F1EE\U0001F1F3 India breaches first, then global
\U0001F3F4\u200D\u2620\uFE0F Ransomware group claims, clearly marked <b>ALLEGED</b> until verified
\U0001F5BC Every alert with a poster image and company logo
#\uFE0F\u20E3 Hashtags to find old posts fast - try #India #Ransomware #DataBreach

\u26A0\uFE0F Attacker claims are <b>unverified</b> until the company or a regulator confirms. We never share leaked data or credentials - only public threat intelligence.

Open source: github.com/MrAlexander0007/DarkFeed
By Data Breach Intel \U0001F510

#DarkFeed #DataBreach #Ransomware #DarkWeb #ThreatIntel #InfoSec"""

def welcome_telegram() -> int:
    """Post + pin the channel welcome message."""
    if not BOT_TOKEN or not CHANNEL_ID:
        print("[welcome] Telegram channel not configured")
        return 2
    res = tg("sendMessage", {"chat_id": CHANNEL_ID, "text": WELCOME_POST,
                             "parse_mode": "HTML", "disable_web_page_preview": True})
    mid = res.get("result", {}).get("message_id")
    print(f"[welcome] posted welcome message id={mid}")
    if mid:
        try:
            tg("pinChatMessage", {"chat_id": CHANNEL_ID, "message_id": mid,
                                  "disable_notification": True})
            print("[welcome] pinned")
        except Exception as e:
            print(f"[welcome] pin failed (pin manually): {e}")
    return 0

# --------------------------------------------------------------------------- #
def main() -> int:
    ap = argparse.ArgumentParser(description="DarkFeed daily breach/dark-web Telegram bot")
    ap.add_argument("--dry-run", action="store_true", help="build digest, print + save report, send nothing")
    ap.add_argument("--once", action="store_true", help="send today's new items to TELEGRAM_CHAT_ID")
    ap.add_argument("--welcome", action="store_true",
                    help="post + pin the channel welcome message")
    ap.add_argument("--test-telegram", action="store_true",
                    help="send one test message + top item to Telegram")
    ap.add_argument("--alerts", action="store_true",
                    help="hourly check: alert only on new items (Telegram if configured), refresh report")
    ap.add_argument("--force", action="store_true", help="with --once, resend even if already seen")
    ap.add_argument("--serve", action="store_true", help="run bot polling + daily scheduler")
    ap.add_argument("--search", default="", help="search collected items for a company/keyword")
    ap.add_argument("--limit", type=int, default=MAX_ITEMS)
    args = ap.parse_args()

    if args.serve:
        return serve()
    if args.welcome:
        return welcome_telegram()
    if args.test_telegram:
        return test_telegram()
    if args.alerts:
        run_alerts()
        return 0
    if args.once:
        if not CHAT_ID:
            print("TELEGRAM_CHAT_ID missing in .env", file=sys.stderr)
            return 2
        sent = send_daily(CHAT_ID, force=args.force)
        print(f"Sent {sent} items to Telegram chat.")
        return 0

    items, status = collect(search=args.search)
    digest = build_digest(items, status, args.limit)
    print(digest)
    report = save_report(items, status, digest)
    print(f"\n[report saved] {report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
