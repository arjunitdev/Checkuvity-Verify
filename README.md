<h1 align="center">Checkuvity-Verify</h1>

<p align="center">
  Hand it a signed file and find out how far to trust it.<br/>
  You get a score from 0 to 100, a plain status, and a few tips on what to do next.
</p>

<p align="center">
  <a href="#how-it-works">How it works</a>
  &nbsp;·&nbsp;
  <a href="https://github.com/arjunitdev/Checkuvity">Checkuvity</a>
</p>

<h3 align="center">Demo video</h3>

<p align="center">
  <a href="https://www.youtube.com/watch?v=t_fUJcdVEUk">
    <img src="https://img.youtube.com/vi/t_fUJcdVEUk/hqdefault.jpg" alt="Checkuvity demo video on YouTube. Click to play." width="640"/>
  </a>
  <br/>
  <a href="https://www.youtube.com/watch?v=t_fUJcdVEUk"><b>&#9654; Watch the demo on YouTube</b></a>
</p>

## Contents

- [What it does](#what-it-does)
- [How it works](#how-it-works)
- [The score](#the-score)
- [What it can't do yet](#what-it-cant-do-yet)
- [Tech stack](#tech-stack)
- [Repo layout](#repo-layout)
- [Run it locally](#run-it-locally)
- [API](#api)

## What it does

Your friend sent you `notes.txt` through [Checkuvity](https://github.com/arjunitdev/Checkuvity),
so you have a zip with three files: `notes.txt`, `notes.sig` and `public_key.pem`.

1. **You upload the zip** on the web page, or `POST` it to the API.
2. **Checkuvity-Verify checks it.** Does the signature match? Has the content changed?
   Is the signing key one you've marked as trusted?
3. **You get an answer** you can act on:

   ```json
   {
     "file_name": "notes.txt",
     "security_score": 40,
     "verification_status": "unknown",
     "signature_valid": true,
     "verification_details": { "hash_matches": true, "chain_valid": false, "timestamp_valid": false },
     "recommendations": [
       "Add the signing key to your trusted registry after verifying the signer",
       "Request a timestamped signature to prove when it was signed",
       "Consider a code signing certificate from a trusted CA"
     ]
   }
   ```

   This one is untouched and properly signed, but the key is new to you, so it lands in
   the middle. Mark the key as trusted and the same file scores higher.

Checkuvity is the signing side. This repo is the checking side.

## How it works

The whole service is one Flask app. Python does the checking: the signature, the hashes
and the score are plain code you can read. Two AI agents do the explaining: the Analyzer
says what the result means, and the Reporter suggests three next steps. They never change
the score.

```mermaid
flowchart LR
    U([You]) --> W[Upload page<br/>web/]
    W -->|POST /upload| API[Flask API<br/>api/]
    API --> P[Upload pipeline<br/>upload/]
    P -->|save row| DB[(Supabase)]
    P -->|score it| A[Agent service<br/>agents/]
    A -->|trusted key?| DB
    A -->|explain + advise| LLM[[OpenAI<br/>optional]]
    P -->|not secure?| M[[Email alert<br/>optional]]
```

| Piece | What it owns |
|---|---|
| `web/` | One upload form, served by Flask at `/`. |
| `api/` | Five routes. Each one checks its inputs and hands off. |
| `upload/` | The upload, one module per step. No Flask inside, so tests can run it. |
| `services.py` | Supabase, agent, storage and email clients, built once at startup. |
| `agents/` | The trust score, plus the two agents that explain it. |
| Supabase | `files` (one row per upload), `security_verifications` (every score), `trusted_public_keys` (keys you've marked). The tables come from Checkuvity's `supabase/` folder. |

### One upload, start to finish

```mermaid
sequenceDiagram
    autonumber
    actor You
    participant P as Upload pipeline
    participant DB as Supabase
    participant A as Agent service
    participant AI as Analyzer + Reporter

    You->>P: POST /api/verification/upload (bundle.zip)
    P->>P: Unzip: file, .sig, public_key.pem
    P->>DB: Save or update the files row
    P->>P: Check the RSA signature
    P->>A: Score it (120 s limit)
    A->>DB: Is this key trusted?
    A->>A: Hash check, score from 100 down
    A->>AI: What does this mean? What should they do?
    AI-->>A: A short read and three tips
    A->>DB: Store the result
    A-->>P: Assessment
    P->>P: Status follows score, email if not secure
    P-->>You: Score, status, details, tips
```

### Why it's built this way

- **Python decides, the AI explains.** A model can't talk a tampered file into a good score.
- **Start at 100 and subtract.** Every lost point traces back to one named problem, so a
  score is easy to explain and easy to argue with.
- **Only Supabase is required.** No OpenAI key means rule-based scoring. No SMTP settings
  means no emails. If Supabase or the agent fail on a cold start, the app still boots,
  `/health` says what's down, and the next upload tries again.
- **We check the signature ourselves first.** Four common RSA schemes get tried before the
  agent runs, so a slow or missing agent never hides whether the signature holds.
- **The agent gets 120 seconds, then we answer anyway.** It runs in a thread. If it runs
  long, you get a "processing" result instead of a hung request.
- **A plain HTTP retry for flaky connections.** Serverless hosts sometimes break the
  Supabase client's connection pool, so connection errors get one retry over REST.
- **One step per file.** `upload/pipeline.py` reads top to bottom like the diagram above.

## The score

Every file starts at 100 and loses points for each problem:

| Problem | Points off |
|---|---|
| Content changed since signing | all 100 |
| Signature doesn't match | 70 |
| Certificate chain not valid | 25 |
| Signing key not in your trusted list | 20 |
| Threat found | 30 |
| No timestamp | 15 |

| Score | Status | Meaning |
|---|---|---|
| 70 to 100 | 🟢 secure | Good to use |
| 50 to 69 | 🟡 warning | Probably fine, check the tips |
| 30 to 49 | 🟠 unknown | Not enough proof either way |
| 0 to 29 | 🔴 blocked | Don't use it |

## What it can't do yet

Better to know these before you rely on a score.

- **The two scoring paths disagree.** Chain and timestamp checks are built for signed
  Windows `.exe` files, so a plain bundle never passes them. With the AI agents on, a good
  file from a new key scores 40. With them off, the same file scores 100.
- **Threat checks are a placeholder.** `agents/tools/threat_intel.py` never reports a
  threat yet, so the 30-point deduction can't happen.
- **The HTTP retry's success is thrown away.** When the Supabase client drops its
  connection, the plain HTTP retry can save the row, but the upload still returns the
  original error. It's marked in `upload/records.py` and is a one-line fix.
- **Requests aren't authenticated.** The API trusts the `user_id` it's sent.
- **Database errors say too much.** Failed saves return the full row and a ready-to-run
  SQL insert. That helps debugging, but don't expose it to strangers.

## Tech stack

| Piece | Why it's here |
|---|---|
| Python 3.11 and Flask | A small API that runs locally or as one serverless function. |
| `cryptography` | RSA signature checks from a widely audited library. |
| AutoGen and OpenAI | Two small agents with one job each: explain, then advise. |
| Supabase | Postgres and file storage in one place, shared with Checkuvity. |
| Vercel | Hosts the API and the upload page together. |

## Repo layout

```
checkuvity-verify/
├── checkuvity_verify/        the service
│   ├── app.py                builds the Flask app
│   ├── services.py           Supabase, agent and email clients, built once
│   ├── settings.py           settings read from the environment
│   ├── api/                  the five routes and the JSON they return
│   ├── upload/               one upload, one file per step
│   │   ├── pipeline.py       runs the steps in order (start here)
│   │   ├── bundle.py         unzip, find the file, .sig and key
│   │   ├── records.py        save the row, with an HTTP retry
│   │   ├── signature.py      RSA check across four common schemes
│   │   └── scoring.py        final score and status
│   ├── agents/               trust scoring and the two AI agents
│   │   ├── service.py        entry point: AI or rule-based
│   │   ├── workflow.py       score, then Analyzer, then Reporter
│   │   ├── config.py         score weights, model settings
│   │   └── tools/            database, key registry, email, signature helpers
│   ├── storage/              Supabase client and file downloads
│   ├── authenticode.py       signed .exe checks
│   ├── diff.py               text diff for changed files
│   └── notify.py             alert emails
├── web/                      the upload page
├── tests/                    offline tests, no keys needed
├── scripts/start.ps1         Windows helper that checks your settings first
├── wsgi.py                   Vercel entry point
└── .env.example              every setting the service reads
```

## Run it locally

You need Python 3.11 or newer and a Supabase project with Checkuvity's tables.

```bash
git clone https://github.com/arjunitdev/Checkuvity-Verify.git
cd Checkuvity-Verify

python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env   # add SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY, and OPENAI_API_KEY for the agents
python -m checkuvity_verify
```

Open http://127.0.0.1:8000 and upload a bundle. `/api/verification/health` tells you which
pieces are connected. On Windows, `scripts/start.ps1` does the same after checking your settings.

Run the tests, which need no keys or network:

```bash
pip install -r requirements-dev.txt
pytest
```

To deploy, run `vercel --prod` and set the same variables in the Vercel project.

## API

All routes live under `/api/verification`.

| Route | What it does |
|---|---|
| `POST /upload` | Upload `bundle.zip`, get the score back |
| `POST /verify` | Re-score a stored file, with a diff if it changed |
| `GET /status/<file_id>` | The latest result |
| `GET /report/<file_id>` | Score, status and diff summary |
| `GET /health` | Which pieces are up |

```bash
curl -F "file=@bundle.zip" http://127.0.0.1:8000/api/verification/upload
```

## License

MIT.
