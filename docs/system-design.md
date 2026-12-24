# System design

Checkuvity-Verify answers one question: **can I trust this file?** You hand it the
bundle that [Checkuvity](https://github.com/arjunitdev/Checkuvity) produced (a file,
its `.sig` and a `public_key.pem`), and it gives back a score from 0 to 100, a plain
status, and a short list of what to do next.

## The pieces

```mermaid
flowchart LR
    U([You]) --> W[Web page<br/>web/]
    W -->|POST /upload| API[Flask API<br/>api/routes.py]
    API --> P[Upload pipeline<br/>upload/]
    P -->|save row| DB[(Supabase<br/>files, security_verifications,<br/>trusted_public_keys)]
    P -->|score it| A[Agent service<br/>agents/]
    A -->|trusted key?| DB
    A -->|explain + advise| LLM[[OpenAI via AutoGen<br/>optional]]
    P -->|not secure?| M[[Email alert<br/>optional]]
```

| Piece | Where | What it owns |
|---|---|---|
| Web page | `web/` | One upload form. Plain HTML and JS, served by Flask at `/`. |
| API | `checkuvity_verify/api/` | Five routes. Each one checks its inputs and hands off. |
| Upload pipeline | `checkuvity_verify/upload/` | The upload, one module per step. No Flask inside. |
| Shared clients | `checkuvity_verify/services.py` | Supabase, agent, storage and email clients, built once. |
| Agent service | `checkuvity_verify/agents/` | Trust score, plus two AI agents that explain it. |
| Supabase | `checkuvity_verify/storage/` | Rows for files, results and trusted keys. |

## One upload, step by step

```mermaid
sequenceDiagram
    autonumber
    actor You
    participant API as Flask API
    participant P as Upload pipeline
    participant DB as Supabase
    participant A as Agent service
    participant AI as Analyzer + Reporter

    You->>API: POST /api/verification/upload (bundle.zip)
    API->>P: handle_upload
    P->>P: Unzip: file, .sig, public_key.pem
    P->>DB: Save or update the files row
    P->>P: Check the RSA signature
    P->>A: verify_file (120 s limit)
    A->>DB: Is this key trusted?
    A->>A: Hash check, score from 100 down
    A->>AI: What does this mean? What should they do?
    AI-->>A: Two to three sentences, three tips
    A->>DB: Store the result
    A-->>P: Assessment
    P->>P: Status follows score
    P-->>You: Score, status, details, tips
```

## How the score works

Every file starts at 100. Each problem takes points off:

| Problem | Points off |
|---|---|
| Content changed since signing | all 100 |
| Signature doesn't match | 70 |
| Certificate chain not valid | 25 |
| Signing key not in the trusted list | 20 |
| Threat found | 30 |
| No timestamp | 15 |

Then the score picks the status: **70 and up is secure**, 50 to 69 is a warning,
30 to 49 is unknown, and below 30 is blocked. The weights live in
`agents/config.py`; the bands are in `upload/scoring.py`.

## Why it's built this way

- **Python decides, the AI explains.** The signature, the hashes and the score are all
  plain code. The two agents only put the result into words and suggest next steps.
  A model can't talk a tampered file into a good score.
- **Start at 100 and subtract.** Each lost point traces back to one named problem,
  so a score is easy to explain and easy to argue with.
- **Every outside service is optional.** No OpenAI key means rule-based scoring.
  No SMTP means no emails. If Supabase or the agent fail on a cold start, the app
  still boots, `/health` says what's down, and the next upload tries again.
- **We check the signature ourselves first.** The upload pipeline tries four common
  RSA schemes before the agent runs, so a slow or missing agent never hides
  whether the signature holds.
- **The agent gets 120 seconds, then we answer anyway.** It runs in a thread. If it
  runs long, you get a "processing" result instead of a hung request.
- **A plain HTTP retry for flaky connections.** Serverless hosts sometimes break the
  Supabase client's connection pool, so connection errors get one retry over REST.
- **One step per file.** `upload/pipeline.py` reads top to bottom like the diagram
  above, and each step can be tested on its own.

## API

All routes live under `/api/verification`.

| Route | What it does |
|---|---|
| `POST /upload` | Upload `bundle.zip`, get the score back. Optional form field `user_id`. |
| `POST /verify` | Re-score a stored file by `file_id`. Adds a text diff if the content changed. |
| `GET /status/<file_id>` | The latest stored result. |
| `GET /report/<file_id>` | Score, status and diff summary. |
| `GET /health` | Which pieces are up. 503 if config, Supabase or the agent is down. |

## Tables it uses

These come from Checkuvity's `supabase/` folder.

- `files`: one row per upload, with the hashes, base64 signature and public key
- `security_verifications`: every score, with details and tips
- `trusted_public_keys`: keys you've marked as trusted or blocked
