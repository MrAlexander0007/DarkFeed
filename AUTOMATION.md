# DarkFeed Automation - Complete Guide

By Data Breach Intel. This document explains exactly how DarkFeed runs
automatically, what each part does, and how to fix it yourself if anything
stops. No coding knowledge needed for the checks in sections 1-6.

## 1. What runs automatically

- A GitHub Actions workflow named **DarkFeed Hourly Alerts**
  (file: `.github/workflows/daily-feed.yml` in this repo).
- Schedule: every 30 minutes, at minutes 17 and 47 UTC
  (that is about :47 and :17 IST, e.g. 12:47 PM, 1:17 PM IST).
- IMPORTANT: GitHub does not guarantee the schedule. It often delays or
  drops scheduled runs, especially on new repos. In practice DarkFeed
  runs a few times a day, not every 30 minutes. This is a GitHub limit,
  not a bug in the code. Gaps of 4-6 hours are normal.
- Each run takes about 30-60 seconds, then stops. It is NOT running
  24/7. Between runs, nothing is running anywhere.

## 2. What one run does, step by step

1. Collects breach/ransomware news from 27+ public RSS feeds plus
   Have I Been Pwned, Google News (global + India) and Hacker News.
   Public clearnet sources only. No .onion sites, no leaked data.
2. Scores every item 0-100 (India, banking/payments, healthcare,
   government, ransomware and large scale score higher).
3. Compares against `seen.json` in the repo. Items already seen are
   skipped, so nothing alerts twice.
4. New items scoring 45 or more are sent as text-only posts to:
   - the owner's Telegram chat (via @thepammibot), and
   - the public channel @darkfeedintel.
   Attacker claims are labelled ALLEGED / unverified. Hashtags are
   added automatically.
5. Saves the day's report to `reports/darkfeed-YYYY-MM-DD.md` and
   `.json`, updates `seen.json`, and commits both back to the repo
   as "DarkFeed Bot" with message "DarkFeed hourly update ...".
6. If there are no new items scoring 45+, the run sends nothing.
   Silence usually means no big new breach, not that it is broken.

## 3. Secrets (never share these)

The workflow reads three GitHub repo secrets
(repo Settings > Secrets and variables > Actions):

- `TELEGRAM_BOT_TOKEN` - token of @thepammibot from @BotFather.
- `TELEGRAM_CHAT_ID` - owner's personal Telegram numeric ID
  (NOT the bot's own ID; that mistake causes
  "the bot can't send messages to the bot").
- `TELEGRAM_CHANNEL_ID` - `@darkfeedintel`.

Rules:
- Never paste the bot token in chat, code, or screenshots.
- If the token ever leaks, open @BotFather in Telegram, send
  `/revoke`, pick @thepammibot, then update the
  `TELEGRAM_BOT_TOKEN` secret in GitHub with the new token.
- The bot must stay an admin of @darkfeedintel with permission to
  post messages, or channel posts will fail.

## 4. How to check if it is working

1. Open https://github.com/MrAlexander0007/DarkFeed/actions
2. Latest run should say "Scheduled" and a green tick.
   - Green tick = success. Red X = failed (see section 5).
   - "Manually run by MrAlexander0007" = someone pressed the button.
3. Check the channel https://t.me/darkfeedintel for new posts.
4. Check repo commits: "DarkFeed hourly update ..." commits from
   DarkFeed Bot mean runs are completing and saving state.

Healthy pattern: a few scheduled runs a day, most green, occasional
gaps. That is normal for GitHub's free schedule.

## 5. Failure emails - what they mean

GitHub emails the repo owner when a run fails:
"[MrAlexander0007/DarkFeed] DarkFeed Hourly Alerts workflow run -
All jobs have failed".

This does NOT mean DarkFeed is off or disabled. It means that one
run crashed. Known causes:

- **Telegram network error** (seen 25-26 Dec 2026):
  `Connection reset by peer` / `Network is unreachable` while sending
  to Telegram. This is a temporary GitHub runner network problem.
  Fixed in code: sending now retries 4 times with pauses, and one
  failed message no longer kills the whole run.
- **Telegram HTTP 403**: bot blocked, removed as channel admin, or
  wrong chat ID. Check section 3.
- **Telegram HTTP 401**: bot token wrong or revoked. Update the
  `TELEGRAM_BOT_TOKEN` secret (section 3).

To see the exact error: open the failed run in Actions, click the
"hourly" job, open the "Hourly alert check" step, read the last
lines. The error is at the bottom.

One failed run is not an emergency. The next scheduled run usually
succeeds, and because `seen.json` is only saved on completed runs,
missed items alert on the next successful run instead of being lost.

## 6. Manual run (test it yourself)

1. Open https://github.com/MrAlexander0007/DarkFeed/actions
2. Click "DarkFeed Hourly Alerts" on the left.
3. Click "Run workflow" (right side), keep branch `main`.
4. Options:
   - Both boxes unticked = normal alert check (same as schedule).
   - `send_test` ticked = sends the top item to chat + channel,
     to prove Telegram delivery works.
   - `send_welcome` ticked = posts and pins the welcome message
     in the channel again.
5. Click the green "Run workflow" button, wait about a minute,
   refresh. Green tick = working.

## 7. If the workflow ever shows as disabled

GitHub disables scheduled workflows in repos with no activity for
60 days, and emails the owner first. DarkFeed commits on most runs,
so this should not happen. If it does:

1. Open the Actions tab. A banner says the scheduled workflow is
   disabled, with an "Enable workflow" button.
2. Click "Enable workflow". Done. No code change needed.

## 8. Making it more reliable (optional)

GitHub's schedule drops many slots. If alerts must arrive within
the hour, use an external trigger such as cron-job.org (free) to
call GitHub's workflow dispatch API every hour. That needs a
GitHub token limited to this repo only (Actions: write) saved in
cron-job.org. Do not set this up casually - the token is a
credential. The current setup (GitHub schedule only) is fine for a
public intel channel; posts are delayed, not lost.

## 9. Files in this repo

- `bot.py` - the whole bot: sources, scoring, Telegram sending,
  commands, reports. Python standard library only.
- `poster.py` - old poster image generator. No longer used for
  alerts (text-only since 21 Dec 2026, images were slow).
- `sources.json` - feed list and watch companies. Add RSS feeds
  here to widen coverage.
- `seen.json` - IDs of items already processed. Do not edit by
  hand; deleting it makes the next run re-seed silently (first run
  after deletion sends no alerts, by design).
- `reports/` - daily feed reports, committed by the bot.
- `.github/workflows/daily-feed.yml` - the schedule and run steps.
- `AUTOMATION.md` - this guide.
- `README.md` - project overview.

## 10. Telegram commands (only when running locally)

Commands like /today, /breaches, /india, /search and photo analysis
reply only while `python3 bot.py --serve` is running on a laptop or
server. GitHub Actions does not answer commands; it only sends
scheduled alerts. The channel works without any of this.

## 11. Quick diagnosis table

- No posts for hours, runs green: no new item scored 45+. Normal.
- No runs for 12+ hours: GitHub dropped slots, or workflow
  disabled (section 7). Do a manual run (section 6).
- Failure email, next run green: temporary network error. Ignore.
- Every run failing: open the log (section 5), check secrets and
  channel admin (section 3).
- Posts in personal chat but not channel: bot lost channel admin
  rights, or `TELEGRAM_CHANNEL_ID` secret changed.
- Duplicate posts: `seen.json` was deleted or a run failed after
  sending but before committing. Rare; next runs settle.
