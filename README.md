# Checkuvity - AI-Powered Digital Signature Verification

Multi-agent file signature verification service with intelligent security analysis using AutoGen agents.

## 🌟 Features

- 🔐 **RSA Signature Verification** - Cryptographic validation of digital signatures
- 🔍 **Hash Integrity Checks** - Detects file tampering via SHA-256 comparison
- 🤖 **2-Agent AI System** - Analyzer + Reporter agents provide intelligent analysis
- 📊 **0-100 Security Scoring** - Inverse scoring model (start perfect, deduct for issues)
- 🔑 **Public Key Trust Registry** - Track trusted vs. untrusted signing keys
- 🚨 **Threat Intelligence** - Integration with threat detection tools
- 📧 **Email Notifications** - Alerts for security issues
- 🌐 **Web Interface** - Modern UI for file upload and results
- ☁️ **Vercel Deployment** - Serverless ready with graceful cold-start handling

## 🤖 AI Agent Architecture

This project uses a **2-agent system** powered by AutoGen and GPT-3.5-turbo:

### **Agent 1: Analyzer**
- **Role:** Interprets raw verification results
- **Input:** Signature status, hash matches, certificate chain, timestamp, trust level, score
- **Output:** Human-readable 2-3 sentence security analysis
- **Example:** *"File has valid cryptographic signature and unchanged content (hash match), but scores 40/100 due to: untrusted signing key (-20 pts), missing certificate chain (-25 pts), and no timestamp (-15 pts). While not tampered, the lack of trust infrastructure poses moderate risk."*

### **Agent 2: Reporter**
- **Role:** Generates actionable security recommendations
- **Input:** Analyzer's analysis + verification context
- **Output:** 3 specific, prioritized recommendations
- **Example:**
  1. *"Add the signing key to your trusted registry after verifying signer identity"*
  2. *"Request a timestamped signature to prove signing time"*
  3. *"Consider using a code signing certificate from a trusted CA"*

**Key Point:** Python tools perform all cryptographic verification. Agents only provide intelligent interpretation and recommendations.

## 📊 Security Scoring (Inverse Model)

**Philosophy:** Start at 100 (perfect security), deduct points for each issue found.

### **Scoring Rules**

| Issue | Deduction | Example Score |
|-------|-----------|---------------|
| **Content modified** (hash mismatch) | **-100** | **0** (CRITICAL) |
| **Timestamp changed** (file re-saved) | **-15** | **85** |
| **Invalid signature** | **-70** | **30** |
| **Certificate chain invalid** | **-25** | **75** |
| **Untrusted public key** | **-20** | **80** |
| **Threats detected** | **-30** | **70** |

### **Status Mapping**

| Score Range | Status | Meaning |
|-------------|--------|---------|
| **70-100** | 🟢 Secure | File is trustworthy |
| **50-69** | 🟡 Warning | Minor issues, proceed with caution |
| **30-49** | 🟠 Unknown | Verification incomplete, needs review |
| **0-29** | 🔴 Blocked | Severe issues, DO NOT USE |

### **Example Scenarios**

```
✅ Perfect File:
   Signature valid + Hash matches + Cert chain + Timestamp + Trusted key
   Score: 100

⚠️ Valid but Untrusted:
   Signature valid + Hash matches - No cert chain - No timestamp - Untrusted key
   Score: 40 (100 - 25 - 15 - 20)

⚠️ Timestamp Changed Only:
   Signature valid + Hash matches - Timestamp changed
   Score: 85 (100 - 15)

❌ Content Tampered:
   Hash mismatch
   Score: 0 (100 - 100)
```

## 🚀 Quick Start

### Prerequisites

- **Python 3.11+**
- **OpenAI API Key** (for AI agents)
- **Supabase Project** (database + storage)

### Installation

```bash
pip install -r requirements.txt
```

### Configuration

Create `.env` file or set environment variables:

```bash
# OpenAI Configuration
OPENAI_API_KEY=sk-proj-...
OPENAI_MODEL=gpt-3.5-turbo

# Supabase Configuration
SUPABASE_URL=https://your-project.supabase.co
SUPABASE_SERVICE_ROLE_KEY=eyJhbGci...

# Agent Mode (optional, default: true if API key present)
USE_AI_AGENTS=true
```

### Run Server

**With AI Agents (PowerShell):**
```powershell
.\start_with_ai.ps1
```

**Or manually:**
```bash
python app.py
```

Server starts at: **http://127.0.0.1:8000**

## 📝 Usage

### 1. Upload File Bundle

Create a ZIP file containing:
```
bundle.zip
├── original_file.txt    # Your file to verify
├── original_file.sig    # RSA signature (256 bytes)
└── public_key.pem       # Public key in PEM format
```

### 2. Get Verification Results

Upload via web interface at `http://127.0.0.1:8000` or API:

```bash
curl -X POST http://127.0.0.1:8000/api/verification/upload \
  -F "file=@bundle.zip"
```

**Response:**
```json
{
  "file_id": "abc123...",
  "security_score": 40,
  "security_status": "unknown",
  "ai_powered": true,
  "agent_count": 2,
  "verification_details": {
    "signature_verified": true,
    "hash_matches": true,
    "chain_valid": false,
    "timestamp_valid": false,
    "cert_subject": null,
    "cert_thumbprint": null
  },
  "ai_analysis": "File has valid signature and unchanged content...",
  "recommendations": [
    "Add the signing key to your trusted registry",
    "Request a timestamped signature from the signer",
    "Consider using a code signing certificate from CA"
  ],
  "threats_detected": [],
  "verified_at": "2025-12-10T12:00:00Z"
}
```

## 🏗️ Project Structure

```
verification_service/
├── app.py                          # Main Flask application
├── wsgi.py                         # Vercel serverless entry point
├── controllers.py                  # API routes & request handling
├── models.py                       # Data models (VerificationResponse, etc.)
├── config.py                       # App configuration
├── requirements.txt                # Python dependencies
│
├── security_agent_service/         # AI Agent System
│   ├── agents/
│   │   ├── analyzer_agent.py       # Agent 1: Security analysis
│   │   └── reporter_agent.py       # Agent 2: Recommendations
│   ├── workflows/
│   │   └── multi_agent_workflow.py # 2-agent orchestration
│   ├── tools/
│   │   ├── verification_tools.py   # Signature & hash verification
│   │   ├── public_key_store.py     # Trust registry
│   │   ├── threat_intel_tools.py   # Threat detection
│   │   ├── supabase_tools.py       # Database operations
│   │   └── email_notifier.py       # Alert notifications
│   ├── models/
│   │   └── security_assessment.py  # Assessment data structures
│   ├── config.py                   # Agent configuration
│   └── service.py                  # Main verification service
│
├── static/                         # Frontend
│   ├── index.html                  # Web UI
│   ├── app.js                      # JavaScript logic
│   └── style.css                   # Styling
│
├── build_scripts/
│   ├── supabase_client.py          # Supabase integration
│   └── verify.py                   # Verification utilities
│
└── vercel.json                     # Vercel deployment config
```

## 🔌 API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/verification/upload` | POST | Upload & verify file bundle |
| `/api/verification/status/<file_id>` | GET | Get verification status |
| `/api/verification/report/<file_id>` | GET | Download detailed report |
| `/api/verification/health` | GET | Service health check |

## ☁️ Deploy to Vercel

```bash
vercel --prod
```

**Environment Variables (set in Vercel dashboard):**
- `OPENAI_API_KEY`
- `OPENAI_MODEL`
- `SUPABASE_URL`
- `SUPABASE_SERVICE_ROLE_KEY`
- `USE_AI_AGENTS` (optional)

## 🧪 How It Works

### Verification Flow

```
1. User uploads ZIP file
   ↓
2. Extract: file + signature + public key
   ↓
3. Upload to Supabase storage
   ↓
4. STEP 1: Basic RSA signature verification (Python cryptography lib)
   ↓
5. STEP 2: Hash integrity check (SHA-256 comparison)
   ↓
6. STEP 3: Calculate security score (inverse scoring)
   ↓
7. STEP 4: Agent 1 (Analyzer) - Generate security analysis
   ↓
8. STEP 5: Agent 2 (Reporter) - Generate recommendations
   ↓
9. Return JSON results
```

### Multi-Agent Workflow

```python
# Python tools do all verification
signature_valid = verify_signature(file)  # True/False
hash_matches = compare_hashes(file)       # True/False
score = calculate_score()                 # 0-100

# Agent 1: Analyzer
analysis = analyzer_agent.generate_reply(
    f"Signature: {signature_valid}, Hash: {hash_matches}, Score: {score}"
)
# Returns: "File is valid but untrusted key..."

# Agent 2: Reporter
recommendations = reporter_agent.generate_reply(
    f"Based on: {analysis}"
)
# Returns: ["Add key to registry", "Request timestamp", ...]
```

## 💰 Cost Considerations

**AI Agents (GPT-3.5-turbo):**
- ~$0.002-0.005 per verification
- Can be disabled: `USE_AI_AGENTS=false`

**Rule-Based Mode (No AI):**
- $0 per verification
- Still provides security scoring
- No intelligent analysis/recommendations

## 🔧 Development

**Run tests:**
```bash
pytest
```

**Local development:**
```bash
# Without AI agents (faster, free)
python app.py

# With AI agents
USE_AI_AGENTS=true OPENAI_API_KEY=sk-... python app.py
```

## 📚 Tech Stack

- **Backend:** Flask (Python 3.11)
- **AI Agents:** AutoGen + OpenAI GPT-3.5-turbo
- **Database:** Supabase (PostgreSQL)
- **Storage:** Supabase Storage
- **Cryptography:** Python `cryptography` library
- **Deployment:** Vercel (serverless)
- **Frontend:** Vanilla HTML/CSS/JavaScript

## 🤝 Contributing

1. Fork the repository
2. Create feature branch (`git checkout -b feature/amazing`)
3. Commit changes (`git commit -m 'Add amazing feature'`)
4. Push to branch (`git push origin feature/amazing`)
5. Open Pull Request

## 📄 License

MIT License - see LICENSE file for details

## 🙏 Acknowledgments

- **AutoGen** by Microsoft - Multi-agent framework
- **OpenAI** - GPT-3.5-turbo model
- **Supabase** - Database and storage
- **Vercel** - Serverless deployment

---

**Agent Version:** 2.0.0-multi-agent
