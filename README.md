<h1 align="center">Checkuvity-Verify</h1>

<p align="center">
  Hand it a signed file and find out how far to trust it.<br/>
  You get a score from 0 to 100, a plain status, and a few tips on what to do next.
</p>

<p align="center">
  <a href="#how-it-works">How it works</a>
  &nbsp;·&nbsp;
  <a href="docs/system-design.md">System design</a>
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

The whole service is one Flask app. When a zip comes in, six small steps run in order:

```mermaid
flowchart LR
    Z[bundle.zip] --> B[Unzip]
    B --> R[Save row<br/>in Supabase]
    R --> S[Check the<br/>signature]
    S --> A[Score it<br/>agents]
    A --> F[Settle score<br/>and status]
    F --> E[Email if<br/>not secure]
```

- **Python does the checking.** Signature, hashes and score are plain code you can read.
- **Two AI agents do the explaining.** The Analyzer says what the result means in two or
  three sentences. The Reporter suggests three next steps. They never change the score.
- **Everything outside the app is optional** except Supabase. No OpenAI key means
  rule-based scoring. No SMTP settings means no emails.

The [system design](docs/system-design.md) has the full picture: every component, one
upload traced end to end, and why each piece is built the way it is.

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
├── docs/system-design.md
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
