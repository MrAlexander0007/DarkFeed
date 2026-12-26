# DarkFeed SOP - Standard Operating Procedure

By Data Breach Intel. Follow this exactly. No guessing.
Companion guide: AUTOMATION.md (how the automation works).

## Purpose

Keep the DarkFeed Telegram channel (@darkfeedintel) posting new
data breach / ransomware alerts automatically, and fix problems
fast when they happen.

## Roles

- Owner (Alex): checks, decisions, secrets, channel admin.
- Bot (@thepammibot): posts alerts. Runs on GitHub Actions.
- Nobody else touches secrets or the repo settings.

## Daily check (2 minutes, once a day)

1. Open https://t.me/darkfeedintel
   - New posts today? Good. Note the latest post time.
   - No posts today? Continue to step 2. Do not panic.
2. Open https://github.com/MrAlexander0007/DarkFeed/actions
   - Latest run green tick? Automation is healthy. No posts just
     means no new item scored 45+. Done.
   - Latest run red X? Go to "Failure procedure" below.
   - No run in the last 12 hours? Go to "No runs procedure".
3. Check email for GitHub failure mails.
   - No mail: done for today.
   - Failure mail: check if a later run already succeeded
     (Actions page). If yes, ignore the mail. If no, failure
     procedure.

## Weekly check (5 minutes, once a week)

1. Actions page: count runs in the last 7 days.
   - Normal: roughly 2-6 scheduled runs a day, most green.
   - Zero runs all week: "No runs procedure".
2. Channel: scroll posts. Check format looks right
   (flag, headline, source link, hashtags, ALLEGED label on
   unverified claims).
3. Repo commits: "DarkFeed hourly update" commits from DarkFeed
   Bot should be recent. That proves state is saving.
4. Confirm @thepammibot is still admin of @darkfeedintel
   (Telegram channel > Administrators).

## Failure procedure (red X run or failure email)

1. Open the failed run: Actions page > click the red run >
   click "hourly" job > open "Hourly alert check" step.
2. Read the last lines. Match the error:
   - `Connection reset by peer` / `Network is unreachable`:
     temporary GitHub network problem. Code retries 4 times
     already. Action: none. Wait for next run. If 3 runs in a
     row fail like this, do a manual run (below).
   - `HTTP 401`: bot token wrong/revoked. Go to "Token procedure".
   - `HTTP 403` / "bot can't send messages to the bot" /
     "chat not found": wrong chat ID or bot removed as channel
     admin. Fix: re-add @thepammibot as channel admin with post
     permission; check `TELEGRAM_CHAT_ID` secret is the owner's
     personal numeric ID, not the bot's ID.
   - `HTTP 429`: Telegram rate limit. Action: none, next run
     retries. If repeated daily, reduce alert volume.
   - Any Python traceback with a file and line number that is not
     network: code bug. Save the error text and fix bot.py, or
     ask Muse with the exact error pasted.
3. After any fix, always do a manual test run (below) and confirm
   green tick + post in channel before closing the incident.
4. Write one line in your notes: date, error, fix. Example:
   "26 Dec 2026 - Telegram connection reset - retry fix pushed."

## No runs procedure (no scheduled run for 12+ hours)

1. Actions page: is there a banner "scheduled workflow is
   disabled"? If yes, click "Enable workflow". Done.
2. No banner: GitHub is dropping schedule slots (known limit).
   Do a manual run (below) to push fresh alerts now.
3. If gaps keep hurting (alerts 5+ hours late regularly),
   decision point: set up cron-job.org external trigger
   (AUTOMATION.md section 8) or accept the gaps. Owner decides.
   Never create tokens/accounts without owner approval.

## Manual run procedure

1. https://github.com/MrAlexander0007/DarkFeed/actions
2. Click "DarkFeed Hourly Alerts" (left side).
3. Click "Run workflow", branch `main`.
4. Choose:
   - Normal check: both boxes unticked.
   - Delivery test: tick `send_test` (top item to chat+channel).
   - Welcome repost: tick `send_welcome` (posts + pins welcome).
5. Green "Run workflow" button. Wait 1 minute. Refresh.
6. Green tick + channel post = success. Red X = failure procedure.

## Token procedure (leak, 401, or rotation)

1. Telegram > @BotFather > send `/revoke` > pick @thepammibot.
   Old token dies immediately. New token is shown once.
2. GitHub repo > Settings > Secrets and variables > Actions >
   `TELEGRAM_BOT_TOKEN` > Update secret > paste new token.
3. Never paste the token in chat, code, screenshots, or docs.
4. Manual test run (`send_test`) to confirm delivery.
5. If the token was leaked publicly, also check the channel for
   posts you did not make and delete them.

## Change procedure (code, sources, schedule)

1. Change one thing at a time.
2. `sources.json`: add/remove RSS feeds here only. Keep JSON valid
   (commas, quotes). A broken JSON breaks every run.
3. `bot.py`: after any edit, manual test run before trusting it.
4. Schedule: edit cron in `.github/workflows/daily-feed.yml`.
   Remember GitHub cron is UTC. IST = UTC + 5:30.
   Current: `17,47 * * * *` (every 30 min, off-peak minutes).
5. Commit with a clear message saying what changed and why.
6. Never edit `seen.json` or `reports/` by hand. The bot owns them.
7. Never commit `.env` or any token. Secrets live only in
   GitHub repo secrets.

## Content rules (never break)

- Public clearnet sources only. No .onion crawling.
- No leaked databases, credentials, or personal data. Ever.
- Attacker/ransomware claims always labelled ALLEGED/unverified.
- Credit line is "By Data Breach Intel". Do not disclose the
  owner's name on DarkFeed surfaces.
- Text-only posts. No poster images (removed 21 Dec 2026).

## Escalation

- One failed run, next run green: ignore. Log it weekly.
- Three failed runs in a row: failure procedure now, manual run.
- No runs 24 hours: no-runs procedure + manual run.
- Channel posts wrong/fake-looking: check the source link in the
  post first. If the source is wrong, delete the post in Telegram
  and note it. Do not edit history silently.
- Token leaked: token procedure immediately, same hour.

## Monthly review (10 minutes)

1. Runs: success rate this month. Failures by type.
2. Channel growth: subscribers, best posts.
3. Sources: any feed dead (no items for weeks)? Replace it in
   `sources.json`.
4. Decide: keep GitHub schedule only, or external trigger.
5. Update this SOP if any step changed in practice.
