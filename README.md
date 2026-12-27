# personal_portfolio_backend

FastAPI SMTP contact backend for the KAIZEN Portfolio (`https://saurabhlokhande.is-a.dev/`).

## Endpoints
- `GET /api/health` — Service status & SMTP configuration check
- `POST /api/contact` — Sends validated contact form emails via SMTP with per-IP & per-email rolling rate limiting

## Setup
```bash
pip install -r requirements.txt
cp .env.example .env   # Fill in real SMTP credentials
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

## Tests
```bash
pytest test_contact_api.py -v
```
