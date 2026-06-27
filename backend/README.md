# Scam Detection Agent — Backend

A production-ready **FastAPI** backend that analyses text messages and images for scam / phishing indicators, returning an explainable risk score with recommended actions.

---

## Architecture

```
Request (text or image)
        │
        ▼
   ┌─────────┐
   │   OCR   │  ← Vision API (if image)
   └────┬────┘
        ▼
   ┌──────────┐
   │ Extractor │  ← Regex + LLM
   └────┬─────┘
        ▼
   ┌────────────────────────────────────────────┐
   │         Parallel Verification              │
   │  ┌──────────┐ ┌─────┐ ┌───────┐ ┌─────┐  │
   │  │Safe Brws.│ │ RBI │ │Domain │ │ LLM │  │
   │  └──────────┘ └─────┘ └───────┘ └─────┘  │
   └────────────────────┬───────────────────────┘
                        ▼
               ┌────────────────┐
               │ Scoring Engine │  ← Deterministic weights
               └───────┬────────┘
                        ▼
               ┌────────────────┐
               │ Verdict Engine │
               └───────┬────────┘
                        ▼
                    Response
```

## Quick Start

### 1. Clone & install

```bash
cd backend
python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
```

### 2. Configure environment

```bash
cp .env.example .env
# Edit .env and add your API keys
```

### 3. Run

```bash
uvicorn app:app --reload --port 8000
```

The API docs are available at **http://localhost:8000/docs**.

---

## API

### `POST /scan`

#### Option A — JSON (text only)

```bash
curl -X POST http://localhost:8000/scan \
  -H "Content-Type: application/json" \
  -d '{
    "text": "Congratulations! You have won Rs 50,000. Click http://free-money.xyz/claim and share your OTP to collect your prize."
  }'
```

#### Option B — Multipart (image upload)

```bash
curl -X POST http://localhost:8000/scan \
  -F "image=@screenshot.png"
```

#### Option C — Multipart (image + text)

```bash
curl -X POST http://localhost:8000/scan \
  -F "image=@screenshot.png" \
  -F "text=Extra context about this message"
```

### Sample Response

```json
{
  "score": 82,
  "risk_level": "CRITICAL",
  "verdict": "Likely Scam",
  "summary": "The message contains strong scam/phishing indicators (5 detected). This is very likely a scam.",
  "reasons": [
    "Unsafe URL detected",
    "Company not RBI-registered",
    "Very new domain: free-money.xyz (12d)",
    "Urgency language",
    "Fake reward / offer"
  ],
  "recommended_actions": [
    "Do not click any links in the message.",
    "Do not share personal or financial information.",
    "Never share OTP, PIN, or CVV with anyone.",
    "Block the sender immediately.",
    "Report to your bank if financial details were shared.",
    "File a complaint at https://cybercrime.gov.in",
    "Report to the National Cyber Crime Helpline: 1930"
  ],
  "modules": {
    "safe_browsing": {
      "safe": false,
      "unsafe_urls": ["http://free-money.xyz/claim"],
      "threats": [{"url": "http://free-money.xyz/claim", "threat_type": "SOCIAL_ENGINEERING", "platform": "ANY_PLATFORM"}],
      "error": null
    },
    "rbi": {
      "matched": false,
      "confidence": 0.0,
      "registered": false,
      "matched_name": null,
      "queried_companies": [],
      "error": null
    },
    "domain": {
      "domains_checked": 1,
      "results": [
        {
          "domain": "free-money.xyz",
          "creation_date": "2025-06-15T00:00:00",
          "expiry_date": "2026-06-15T00:00:00",
          "registrar": "NameCheap Inc.",
          "domain_age_days": 12,
          "domain_risk": "critical",
          "suspicious_tld": true
        }
      ],
      "highest_risk": "critical",
      "error": null
    },
    "llm": {
      "urgency": true,
      "pressure_language": true,
      "asks_for_money": false,
      "asks_bank_details": false,
      "asks_otp": true,
      "fake_offer": true,
      "reward_scam": true,
      "phishing": true,
      "confidence": 0.95,
      "reason": "Classic prize scam with urgency, OTP request, and suspicious link.",
      "error": null
    }
  }
}
```

### `GET /health`

```bash
curl http://localhost:8000/health
# {"status":"ok"}
```

---

## Environment Variables

| Variable | Description | Required |
|---|---|---|
| `GOOGLE_SAFE_BROWSING_KEY` | Google Safe Browsing API v4 key | Yes |
| `LLM_BASE_URL` | OpenAI-compatible chat endpoint | Yes |
| `LLM_API_KEY` | API key for the LLM provider | Yes |
| `LLM_MODEL` | Model name (e.g. `gpt-4o-mini`) | Yes |
| `OCR_PROVIDER` | Vision provider identifier | No (default `openai`) |
| `OCR_BASE_URL` | Vision API endpoint | No (default same as LLM) |
| `OCR_API_KEY` | Vision API key | No (default same as LLM) |
| `OCR_MODEL` | Vision model name | No (default `gpt-4o-mini`) |

---

## Scoring Weights

| Signal | Points |
|---|---|
| Unsafe URL (Safe Browsing) | +35 |
| Company not RBI-registered | +25 |
| OTP request | +25 |
| Bank details request | +20 |
| Domain < 30 days old | +20 |
| Fake reward / offer | +20 |
| Phishing indicators | +15 |
| Asks for money | +15 |
| Suspicious TLD | +10 |
| Urgency language | +10 |
| Pressure tactics | +10 |

Score is clamped to **0–100**.

| Score | Risk Level | Verdict |
|---|---|---|
| 0–20 | SAFE | Safe |
| 21–50 | SUSPICIOUS | Suspicious |
| 51–75 | HIGH | High Risk |
| 76–100 | CRITICAL | Likely Scam |

---

## Project Structure

```
backend/
├── app.py                  # FastAPI application
├── config.py               # Pydantic settings
├── requirements.txt
├── .env.example
├── data/
│   └── rbi_registered.csv  # RBI-registered entities
├── models/
│   ├── request.py          # Request & extraction models
│   └── response.py         # Response & module result models
├── routers/
│   └── scam.py             # POST /scan endpoint
├── services/
│   ├── ocr.py              # Vision-based OCR
│   ├── extractor.py        # Regex + LLM extraction
│   ├── safe_browsing.py    # Google Safe Browsing API
│   ├── rbi.py              # RBI entity fuzzy matching
│   ├── domain.py           # WHOIS & domain intelligence
│   ├── llm.py              # LLM scam analysis
│   ├── scorer.py           # Deterministic risk scoring
│   └── verdict.py          # Verdict & action generator
└── utils/
    ├── logger.py           # Loguru configuration
    └── regex.py            # URL / email / phone patterns
```

---

## License

MIT
