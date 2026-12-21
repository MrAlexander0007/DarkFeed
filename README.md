![DarkFeed banner](banner.png)

[![DarkFeed Hourly Alerts](https://github.com/MrAlexander0007/DarkFeed/actions/workflows/daily-feed.yml/badge.svg)](https://github.com/MrAlexander0007/DarkFeed/actions/workflows/daily-feed.yml)

# DarkFeed - Daily Dark Web / Data Breach Telegram Bot

Created by **Alexander** - Cyber Security Engineer, Bug Bounty Hunter, SOC Analyst

A defensive threat-intelligence bot that builds a daily feed of data breaches,
ransomware leak-site claims, dark-web signals and social/forum chatter, and
sends it to Telegram with the company name, source, date, summary, link and
company/article photo.

![Breach poster example](samples/poster-example.png)

## What it collects (public clearnet sources only)

- **Ransomware.live** public API - ransomware groups' leak-site victim claims.
  Always labelled **"Attacker claim - unverified"**.
- **Have I Been Pwned** public breaches list - newly added confirmed breaches,
  with record counts.
- **Security news RSS (27 feeds)** - DataBreaches.net, BleepingComputer,
  The Hacker News, Krebs on Security, SecurityWeek, Infosecurity Magazine,
  Help Net Security, Dark Reading, Recorded Future, CISA advisories,
  The Record, CyberScoop, Security Affairs, GBHackers, CSO Online,
  Graham Cluley, Malwarebytes, ESET WeLiveSecurity, Kaspersky Securelist,
  Unit42, Microsoft Security Blog.
- **India sources** - The Cyber Express, ET CISO, Inc42, YourStory, plus
  Google News India breach search.
- **Google News RSS** - global breach search + India breach search.
- **Hacker News** (Algolia API) - forum/discussion posts about breaches.
- **X (Twitter)** - optional, only if you add your own `X_BEARER_TOKEN`.
- **Public Telegram channels** - optional, only channels you list in
  `sources.json` (read through the public `t.me/s/` preview, no login).
- **Extra forum RSS** - optional, add public forum feeds in `sources.json`.

## What it does NOT do

- No .onion crawling. Onion links in source data are stripped, never fetched.
- No private/invite-only forums, no leaked databases, no credentials, no
  personal data lookup. Summaries have email addresses removed.
- Attacker and social claims are never presented as confirmed breaches.

## Each item shows

Company, country (when known), type (Data Breach / Ransomware / Dark Web
Claim), date, source, confidence, records count (when stated), sector and
India tags, a 0-100 priority score, summary, source link, and a photo
sent as a Telegram photo message with a generated breach poster
(company, category stamp, affected count, date/source, what happened).

Scoring boosts India-related items, banking/payments, healthcare, government
and energy sectors, ransomware, large stated scale, confirmed sources and
freshness. Add companies to `watch_companies` in `sources.json` to boost them.

## Sample output

A real live run is in
[samples/sample-daily-feed-2026-12-21.md](samples/sample-daily-feed-2026-12-21.md)
- 135 items collected from 14 working sources, top items scored and ranked.

## Hourly alerts + daily report (GitHub Actions)

This repo updates itself every hour. The
[DarkFeed Hourly Alerts workflow](.github/workflows/daily-feed.yml) runs
**every hour at minute 30** (one run lands at 09:00 IST) on GitHub's
servers - no laptop or VPS needed. Each run:

- collects the feed from all sources
- alerts only on **new** items scoring 45+ (`seen.json` in the repo
  prevents repeat alerts; the first run just seeds it, no spam)
- refreshes today's report `reports/darkfeed-YYYY-MM-DD.md` and `.json`
  and commits any changes back to this repo

You can also run it anytime from the **Actions** tab (Run workflow).
GitHub may delay scheduled runs by a few minutes - this is near-live
hourly alerting, not a 24/7 server, so Telegram commands like `/today`
only reply while you run `python3 bot.py --serve` yourself.

To receive hourly alerts on Telegram, add `TELEGRAM_BOT_TOKEN` and
`TELEGRAM_CHAT_ID` as repository secrets (Settings > Secrets and
variables > Actions). The workflow sends new items to Telegram only when
both secrets exist; otherwise it is report-only. Secrets never appear in
the repo.

## Telegram commands

- `/today` - today's top items with photos
- `/breaches` - latest confirmed data breaches
- `/ransomware` - latest ransomware leak claims (unverified)
- `/india` - India-related items only
- `/search <company>` - search all sources for a company
- `/sources` - every source checked, with per-source status
- `/analyze <url>` - analyze a news/forum link: title, company guess, type,
  summary and photo
- Send a **photo/screenshot** - the bot analyzes format, dimensions, SHA-256,
  EXIF presence, OCR text (if tesseract is installed), domains mentioned and
  breach/leak risk keywords
- `/help`

## Setup

```bash
git clone https://github.com/MrAlexander0007/DarkFeed.git
cd DarkFeed
cp .env.example .env
```

1. In Telegram, open **@BotFather**, send `/newbot`, choose a name and username.
   BotFather gives you a token. Keep it private - never commit it or paste it
   in chat/screenshots.
2. Fill `TELEGRAM_BOT_TOKEN` in `.env`.
3. Open your new bot in Telegram and tap **Start**, send `/help`.
4. Get your chat ID from **@userinfobot** and put it in `TELEGRAM_CHAT_ID`.
5. Optional: add `X_BEARER_TOKEN` (from your own X developer account) for X
   search, and public channels/forums/watchlist companies in `sources.json`.

## Run

No required dependencies - Python 3.10+ standard library only.
Optional: `pip install Pillow` enables generated company alert-card photos.
Optional: install `tesseract` for OCR in photo analysis.

```bash
python3 bot.py --dry-run     # build today's digest, print it, save reports/ - sends nothing
python3 bot.py --search "Example Bank"
python3 bot.py --once        # send today's new items to your Telegram chat
python3 bot.py --alerts      # hourly check, alert only on new items
python3 bot.py --serve       # run the bot + daily scheduler (DAILY_TIME, default 09:00 IST)
```

Windows: use `py bot.py --dry-run` etc. Or double-click `run.bat` after
filling `.env` (it runs `--serve`).

Daily reports are saved to `reports/darkfeed-YYYY-MM-DD.md` and `.json`.
Already-sent items are remembered in `seen.json`, so the daily run only sends
new items.

## Verify a claim before you post it

Ransomware and social claims are often exaggerated, recycled, or false.
Before posting publicly, check for a company statement, a regulator/CERT-In
notice, or reporting from a second reputable source. DarkFeed labels the
confidence of every item for exactly this reason.

## Support

- Buy Me a Coffee: https://buymeacoffee.com/mralexander
- PayPal: https://www.paypal.com/donate/?business=bhargavkalla1%40gmail.com&currency_code=USD

## License

MIT - see [LICENSE](LICENSE).
