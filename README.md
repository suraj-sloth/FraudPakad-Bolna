<p align="center"><img src="static/logo.svg" alt="FraudPakad logo: a red shield with the letters FP" width="96"></p>

# FraudPakad × Bolna

[![tests](https://github.com/suraj-sloth/FraudPakad-Bolna/actions/workflows/tests.yml/badge.svg)](https://github.com/suraj-sloth/FraudPakad-Bolna/actions/workflows/tests.yml)

**Scam call? Add us to the call. We'll warn you on the call, and tell your family.**

A [Bolna](https://bolna.ai) voice agent that you merge into a suspicious phone call, the same way you'd add a family member.
It listens, recognises the scam *script*, **says the warning out loud on the call**, and pushes an alert to your family's phones while the call is still going.

The app is a **PWA**: sign in with your phone number (FraudPakad *calls you* and reads out a code, so there's no password and no SMS),
add your parents, turn on alerts, and tap **🛡️ Shield** when a call feels wrong. There's an optional Android caller-ID app too.

<p align="center"><img src="docs/telegram-alert.png" alt="FraudPakad Telegram bot: onboarding, protecting Papa, then a live scam alert for a UPI refund scam" width="640"></p>
<p align="center"><sub>The family alert from the first FraudPakad build, which sent alerts over Telegram. The PWA sends the same alert as a push notification. Phone numbers blurred.</sub></p>

## Why it works

- **A cloned voice doesn't help the scammer: we judge the *intent*, not the voice.**
  Voice clones get better every month, but the scam script stays the same: an authority claim, a threat, secrecy, then "pay now".
  The Bolna agent's LLM reads what the caller is trying to make you do, so a perfect clone of your son's voice asking for an urgent UPI transfer still gets flagged.
- **It speaks up on the call.** A notification can go unread, but a voice saying *"FraudPakad warning: this is a scam, don't pay, hang up"* can't.
  It also tells the scammer they've been caught.
- **The family is told in real time.** Scammers depend on isolation ("don't tell anyone, stay on the line"). The family gets a 🟡 heads-up, then a 🚨 alert, *during* the call.
- **Nothing to install from a store, built for scared parents.** One big **🛡️ Shield** button: FraudPakad calls you, you tap **Merge**.
- **Sign-in that proves the number.** Shield only ever rings the number you verified at sign-in, so nobody can use FraudPakad to call strangers.
  The sign-in call also teaches you what the real FraudPakad sounds like.
- **One platform for the voice side.** Bolna provides the live speech-to-text, the LLM, the voice, Shield's outbound call and the sign-in call.
  No number to buy: both outbound calls use Bolna's shared number.
  Our server is one small Python process (FastAPI + SQLite) on a home thin client. It only receives Bolna's tool calls and webhooks and sends Web Push.

> Built at the Bolna hackathon, from [FraudPakad](https://github.com/suraj-sloth/FraudPakad) (Fraud Shield hackathon, Dec 2026), whose Twilio + Sarvam pipeline is replaced here by a single Bolna agent.

---

## How someone uses it

1. A suspicious call comes in: "digital arrest", a fake CBI officer, a seized parcel, KYC, a "wrong UPI transfer".
2. They tap **🛡️ Shield my call** in the PWA, or on the Caller ID app's notification. FraudPakad calls them, and they answer (*Hold & Accept*) and tap **Merge**.
   With a Bolna number of your own, they can also dial it themselves: *Add call → FraudPakad → Merge*.
3. The agent says once, *"FraudPakad is listening"*, then stays quiet while both people talk.
4. When the agent's LLM sees a scam forming, it calls FraudPakad's `report_scam_risk` tool:
   - **🟡 Suspicious:** the family gets a push heads-up. The agent stays silent.
   - **🚨 Scam:** the family gets the full alert (red flags plus a one-line roast of the scammer's script),
     and the tool's reply tells the agent to **speak the warning on the call**, in Hindi and English.
   - **Call ends:** Bolna's webhook tells us, and the family gets a summary and a reminder to call **1930** if money was sent.

## The Android app (the main app)

One app in [`android/`](android/), with no website needed:

- **Sign in with your phone.** FraudPakad calls you and reads out a 6-digit code.
- **🛡️ Shield my call:** one big button. FraudPakad calls you, you tap **Merge**.
- **Numbers you protect:** add Papa and Mummy, and you get **scam alerts as push notifications** (Firebase Cloud Messaging) the moment the agent flags their call.
- **Caller ID for unknown numbers**, below.
- **On the call, the agent speaks up:** first the warning in Hindi and English, then one witty line aimed at the scammer.
  If the scammer keeps pushing, it can answer with up to 3 short comebacks, e.g. *"CBI ka office WhatsApp pe chalta hai? Bhai, budget cut ho gaya kya?"*
  It mocks only the scam script, never the person it protects.

- **Every unknown incoming call is checked** against the numbers FraudPakad has caught, before the phone rings.
  This uses Android's call-screening role, the one Truecaller uses.
  - A known scam number shows **⚠️ Reported SCAM number**, and can be blocked automatically.
  - Any other unknown number gets a notification with **🛡️ Shield this call**. Tapping it rings you with the Bolna agent, and you tap **Merge**.
- **The network effect:** when the Bolna agent confirms a scam on a shielded call, the server learns the scammer's number from the app.
  That number is then flagged on **every** FraudPakad phone, and the family alert says so.
  User reports count too: two reports flag a number.
- **What it doesn't do:** the app never hears the call. Android reserves call audio for system apps.
  So FraudPakad joins as a call participant, through the Bolna agent, instead of spying on the call.
- **Setup:**
  1. Install the APK from the [`apk-latest` release](https://github.com/suraj-sloth/FraudPakad-Bolna/releases/tag/apk-latest). GitHub Actions builds it on every push.
  2. Sign in with your phone in the app.
  3. Make FraudPakad your caller ID & spam app, and allow notifications.
- **Push alerts setup (for your own server):** create a free Firebase project and add an Android app with the package `ai.fraudpakad.callerid`.
  - Put its `google-services.json` in the `GOOGLE_SERVICES_JSON` repo secret; CI writes it into the build.
  - Put a service account key on the server as `fcm_service_account.json`.
  - Neither file is ever committed. `fcm.py` signs the Google OAuth token itself, so no Google SDK is needed.
  - Set the repo variable `FRAUDPAKAD_SERVER` to your `https://` host.
- **Server API:** `app_api.py`. Each signed-in phone gets its own token, stored hashed.
  - Sign-in: `/auth/otp/start`, then `/api/app/login`.
  - Account and numbers: `/api/app/me`, `/api/app/watch`, `/api/app/push-token`.
  - Calls: `/api/app/shield`, `/api/app/lookup`, `/api/app/report`.

## Protecting a parent (2 minutes)

1. Open the site, **sign in with your phone**, tap **Turn on alerts**, and add FraudPakad to your home screen.
2. Under **Numbers you protect**, add your parent, e.g. "Papa".
3. Help Papa sign in on his phone, and show him the big **🛡️ Shield** button.

The old Telegram bot is still in the code (`ENABLE_TELEGRAM=true` turns it back on).

---

## Architecture

```
 Papa's phone ──Add call + Merge──► Bolna number ──► Bolna agent "FraudPakad Guardian"
      ▲    (or "Call me now": POST api.bolna.ai/call)      speech-to-text → LLM (scam prompt) → voice
      │                                                    │                      │
      │◄──────────── spoken warning on the call ───────────┘                      │
      │                                       report_scam_risk tool ──POST /bolna/tool/report──┐
      │                                       execution webhook ─────POST /bolna/webhook/{s}──┤
      │                                                                                       ▼
      └───────── Web Push: advice to Papa, 🟡/🚨 alerts to family ◄── FraudPakad (FastAPI + SQLite)
```

| Piece | Where | Notes |
|---|---|---|
| Agent prompt | `bolna/agent_prompt.md` | Silent-listener behaviour, Indian scam patterns, risk levels, when to call the tool. Uses Bolna's auto-injected `{{from_number}}`, `{{to_number}}` and `{call_sid}`. |
| Tool | `bolna/report_scam_risk.json` | Bolna custom function (`custom_task`, POST with a Bearer secret). Its JSON reply tells the agent whether to stay silent or speak the warning. |
| Tool endpoint | `server.py` `/bolna/tool/report` | Works out which number is the protected person (not our own Bolna numbers, preferably a subscriber), applies the verdict (it never steps down), sends Telegram alerts once per level. |
| Call lifecycle | `server.py` `/bolna/webhook/{secret}` | Bolna execution webhook: `in-progress` starts the call, terminal statuses end it, store the transcript and send the family summary once. |
| Caller lookup | `server.py` `/bolna/caller` | Optional inbound "internal API" data source, so the prompt knows the protected person's name. |
| Call-me | `accounts.py` `bolna_call()` | `POST /call` with the agent id, the user's number and their name as `user_data`. |
| PWA, sign-in, push | `web.py` | Phone sign-in: a second Bolna agent calls and reads a 6-digit code, with per-number and overall call limits and 5 tries per code. Web Push (VAPID) to every device the user enabled. Manifest, service worker, icons. |
| Accounts and pages | `accounts.py` | Users, protected numbers, Shield (only your own verified number), landing page and dashboard. The Telegram bot is still here, off by default. |
| Agent setup | `scripts/bolna_setup.py` | Creates the agent through Bolna's API from the two files above, and links the inbound number. |

---

## Running it

Requires Python 3.10+.

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env    # fill in PUBLIC_HOST, TELEGRAM_BOT_TOKEN, BOLNA_API_KEY, and random secrets
.venv/bin/uvicorn server:app --host 127.0.0.1 --port 8001 --proxy-headers
```

Expose it over public HTTPS so Bolna and browsers can reach it (PWAs and Web Push need HTTPS). We use Tailscale Funnel:

```bash
sudo tailscale funnel --bg --https=8443 http://127.0.0.1:8001
```

### Set up the Bolna agent

```bash
.venv/bin/python scripts/bolna_setup.py check            # the key works, wallet balance
.venv/bin/python scripts/bolna_setup.py create           # prints BOLNA_AGENT_ID → put it in .env
.venv/bin/python scripts/bolna_setup.py numbers          # your Bolna numbers and their ids
.venv/bin/python scripts/bolna_setup.py link <number-id> # that number now answers with the agent → FRAUD_SHIELD_NUMBER
```

`create --dry-run` prints the full agent body (with the secret masked). The script never prints your key or secret.

**Or in the dashboard:** create an agent, paste `bolna/agent_prompt.md` as the prompt, and add a custom function from
`python scripts/bolna_setup.py tool-json` (replace the token placeholder with your `BOLNA_SECRET`).
Then set the agent webhook to `https://PUBLIC_HOST/bolna/webhook/<BOLNA_SECRET>` and turn off "check if user is online".
Optionally, under **Inbound → Use your internal APIs**, set `https://PUBLIC_HOST/bolna/caller` with your `BOLNA_SECRET` as the token.

Phone sign-in needs the small code-reading agent: `scripts/bolna_setup.py create-otp`, then set `BOLNA_OTP_AGENT_ID`.
If a code call can't go through during a demo, `/auth/admin-login?token=$ADMIN_TOKEN&phone=<number>` signs in directly.

### Testing without a phone

```bash
curl -X POST "https://PUBLIC_HOST/api/simulate?admin=$ADMIN_TOKEN" -H 'Content-Type: application/json' -d '{
  "caller": "+919876543210", "risk": "scam", "scam_type": "Digital arrest (fake CBI)",
  "red_flags": "claims CBI ; threatens arrest ; demands Rs 50,000", "relative_summary": "Caller says he is CBI and wants money.",
  "victim_advice_hi": "यह फ्रॉड है। फ़ोन काटें।", "victim_advice_en": "This is a scam. Hang up."}'
```

This runs the same path as a real `report_scam_risk` tool call. To see every call live, open `/live?admin=$ADMIN_TOKEN`.
Logged-in users see only the calls of numbers they protect.

### Automated tests

```bash
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q tests
```

The tests run offline in about a second (Bolna, Web Push and Telegram are faked, and each test gets a fresh SQLite DB). They cover:
- **Phone sign-in:** the code goes to the OTP agent, wrong codes run out, codes expire, and call limits apply per number and overall.
  An existing account with the same number is reused, and Shield only rings your own verified number.
- **Push:** a raw P-256 public key, subscribing needs sign-in, alerts reach family devices, and dead subscriptions are removed.
- **Bolna tool:** the secret, JSON, form and GET bodies, string tool params, bad risk values, and inbound versus call-me direction.
- **Agent instructions:** what the agent is told to say at each risk level.
- **Webhook lifecycle:** start, report, end, exactly one summary across several terminal webhooks, and matching calls when ids differ.
- **Alerts:** escalation, never downgrading, and exactly one alert per level.
- **What we send Bolna:** the call-me request, and the agent body (the setup script never prints the secret).
- **Android app API:** pairing works once, tokens are stored hashed, the shield-then-scam flow flags the number, suspicious calls don't, and one user report isn't enough.
- **Privacy, auth and the bot.**
- **Accessibility:** WCAG AA contrast, labels, `lang="hi"` on Hindi text, headings, landmarks and the live region.

---

## Roadmap

- **WhatsApp voice and video calls.** Bolna agents can answer WhatsApp numbers, and most "digital arrest" scams happen on WhatsApp video.
- **Deepfake liveness challenges.** The agent asks the caller to do something a real-time clone can't: hum low to high, or answer a family question.
- **More Indian languages** with Bolna's multilingual agents, switching language mid-call.
- **One-tap reporting** to Sanchar Saathi (Chakshu) and cybercrime.gov.in, prefilled from the call summary.
- **Family-group alerts** with a "who's calling Papa?" button.

## Privacy

FraudPakad only listens when the user merges it into a call.
The call runs on our Bolna agent, so Bolna processes the audio and keeps the call record in our Bolna account.
Our server keeps the transcript in memory for at most an hour, and stores only phone numbers, the numbers each user chooses to protect, and push subscriptions.

## If you've already been scammed

Call **1930** (National Cyber Crime Helpline) immediately, or report at [cybercrime.gov.in](https://cybercrime.gov.in). The first hour matters most.
