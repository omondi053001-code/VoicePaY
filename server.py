import os
import json
import base64
import sqlite3
from datetime import datetime
import httpx
import psycopg
from psycopg.rows import dict_row
import stripe
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

app = FastAPI(
    title="OmniPay Unified Payment Orchestrator",
    version="1.1.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ==============================================================================
# CONFIGURATION
# ==============================================================================
MPESA_ENV = os.getenv("MPESA_ENV", "sandbox")
_MPESA_SUBDOMAIN = "sandbox" if MPESA_ENV == "sandbox" else "api"
MPESA_BASE = f"https://{_MPESA_SUBDOMAIN}.safaricom.co.ke"

MPESA_CONSUMER_KEY = os.getenv("MPESA_CONSUMER_KEY", "placeholder")
MPESA_CONSUMER_SECRET = os.getenv("MPESA_CONSUMER_SECRET", "placeholder")
MPESA_SHORTCODE = os.getenv("MPESA_SHORTCODE", "174379")
MPESA_PASSKEY = os.getenv("MPESA_PASSKEY", "placeholder")
PUBLIC_CALLBACK_URL = os.getenv("PUBLIC_CALLBACK_URL", "http://localhost:8000")

stripe.api_key = os.getenv("STRIPE_SECRET_KEY", "sk_test_placeholder")

# ==============================================================================
# PERMANENT POSTGRESQL (CLOUD) WITH SQLITE FALLBACK (LOCAL)
# ==============================================================================
DATABASE_URL = os.getenv("DATABASE_URL", "")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

DB_PATH = os.getenv("DB_PATH", "omnipay_ledger.db")

def init_db():
    create_sql = """
        CREATE TABLE IF NOT EXISTS transactions (
            tx_id TEXT PRIMARY KEY,
            rail TEXT NOT NULL,
            status TEXT NOT NULL,
            phone TEXT,
            amount DOUBLE PRECISION NOT NULL,
            currency TEXT DEFAULT 'KES',
            raw_json TEXT,
            created_at TEXT NOT NULL
        )
    """
    if DATABASE_URL:
        with psycopg.connect(DATABASE_URL) as conn:
            conn.execute(create_sql)
    else:
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(create_sql)

def save_tx(tx_id: str, rail: str, status: str, phone: str | None, amount: float, currency: str, raw_json: str):
    now = datetime.utcnow().isoformat()
    if DATABASE_URL:
        with psycopg.connect(DATABASE_URL) as conn:
            conn.execute(
                """
                INSERT INTO transactions (tx_id, rail, status, phone, amount, currency, raw_json, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (tx_id) DO UPDATE SET status = EXCLUDED.status, raw_json = EXCLUDED.raw_json
                """,
                (tx_id, rail, status, phone, amount, currency, raw_json, now),
            )
    else:
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO transactions (tx_id, rail, status, phone, amount, currency, raw_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (tx_id, rail, status, phone, amount, currency, raw_json, now),
            )

def update_tx_status(tx_id: str, status: str, raw_json: str):
    if DATABASE_URL:
        with psycopg.connect(DATABASE_URL) as conn:
            conn.execute(
                "UPDATE transactions SET status = %s, raw_json = %s WHERE tx_id = %s",
                (status, raw_json, tx_id),
            )
    else:
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(
                "UPDATE transactions SET status = ?, raw_json = ? WHERE tx_id = ?",
                (status, raw_json, tx_id),
            )

init_db()

# ==============================================================================
# REQUEST MODELS
# ==============================================================================
class MpesaStkRequest(BaseModel):
    phone_number: str = Field(..., example="254711679892")
    amount: int = Field(..., gt=0, example=1)
    account_reference: str = Field(default="VOICEPAY01", example="VOICEPAY01")
    transaction_desc: str = Field(default="Voice Wallet Payment", example="Voice Wallet Payment")

class StripeIntentRequest(BaseModel):
    amount_cents: int = Field(..., gt=0, example=1500)
    currency: str = Field(default="usd", example="usd")
    description: str = Field(default="OmniPay Voice Payment")

class QrPayloadRequest(BaseModel):
    recipient_id: str = Field(..., example="254711679892")
    amount: float = Field(..., gt=0, example=500.0)
    currency: str = Field(default="KES", example="KES")
    rail: str = Field(default="MPESA", example="MPESA")

# ==============================================================================
# HELPER FUNCTIONS
# ==============================================================================
async def get_mpesa_access_token() -> str:
    credentials = f"{MPESA_CONSUMER_KEY}:{MPESA_CONSUMER_SECRET}"
    encoded = base64.b64encode(credentials.encode()).decode()
    url = f"{MPESA_BASE}/oauth/v1/generate?grant_type=client_credentials"

    async with httpx.AsyncClient(timeout=20.0) as client:
        response = await client.get(
            url, headers={"Authorization": f"Basic {encoded}"}
        )
        if response.status_code != 200:
            raise HTTPException(
                status_code=502,
                detail=f"Daraja OAuth failed ({response.status_code}): {response.text}",
            )
        return response.json()["access_token"]

# ==============================================================================
# ENDPOINTS
# ==============================================================================
@app.get("/")
async def health_check():
    return {
        "status": "online",
        "service": "OmniPay Voice Wallet API",
        "database": "postgresql" if DATABASE_URL else "sqlite",
        "mpesa_env": MPESA_ENV,
        "callback_url": PUBLIC_CALLBACK_URL,
    }

@app.post("/api/v1/mpesa/stkpush")
async def trigger_mpesa_stk_push(payload: MpesaStkRequest):
    token = await get_mpesa_access_token()
    timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
    raw_password = f"{MPESA_SHORTCODE}{MPESA_PASSKEY}{timestamp}"
    password = base64.b64encode(raw_password.encode()).decode()

    stk_url = f"{MPESA_BASE}/mpesa/stkpush/v1/processrequest"
    stk_body = {
        "BusinessShortCode": MPESA_SHORTCODE,
        "Password": password,
        "Timestamp": timestamp,
        "TransactionType": "CustomerPayBillOnline",
        "Amount": payload.amount,
        "PartyA": payload.phone_number,
        "PartyB": MPESA_SHORTCODE,
        "PhoneNumber": payload.phone_number,
        "CallBackURL": f"{PUBLIC_CALLBACK_URL}/api/v1/mpesa/callback",
        "AccountReference": payload.account_reference,
        "TransactionDesc": payload.transaction_desc,
    }

    async with httpx.AsyncClient(timeout=25.0) as client:
        response = await client.post(
            stk_url,
            json=stk_body,
            headers={"Authorization": f"Bearer {token}"},
        )
        data = response.json()
        if response.status_code != 200:
            raise HTTPException(status_code=response.status_code, detail=data)

        checkout_id = data.get("CheckoutRequestID", timestamp)
        save_tx(checkout_id, "MPESA", "PENDING", payload.phone_number, payload.amount, "KES", json.dumps(data))
        return data

@app.post("/api/v1/mpesa/callback")
async def mpesa_callback(body: dict):
    stk_callback = body.get("Body", {}).get("stkCallback", {})
    checkout_id = stk_callback.get("CheckoutRequestID")
    result_code = stk_callback.get("ResultCode")

    if checkout_id:
        new_status = "SUCCESS" if result_code == 0 else "FAILED"
        update_tx_status(checkout_id, new_status, json.dumps(stk_callback))

    return {"ResultCode": 0, "ResultDesc": "Accepted"}

@app.post("/api/v1/stripe/payment-intent")
async def create_stripe_intent(payload: StripeIntentRequest):
    try:
        intent = stripe.PaymentIntent.create(
            amount=payload.amount_cents,
            currency=payload.currency,
            description=payload.description,
        )
        save_tx(
            intent.id,
            "STRIPE",
            intent.status,
            None,
            payload.amount_cents / 100.0,
            payload.currency.upper(),
            json.dumps({"id": intent.id, "status": intent.status}),
        )
        return {"client_secret": intent.client_secret, "id": intent.id}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))

@app.post("/api/v1/qr/generate")
async def generate_qr_payload(payload: QrPayloadRequest):
    qr_string = f"OMNIPAY|{payload.recipient_id}|{payload.amount}|{payload.currency}|{payload.rail}"
    return {"qr_payload": qr_string}

@app.get("/api/v1/ledger")
async def get_ledger():
    if DATABASE_URL:
        with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
            rows = conn.execute("SELECT * FROM transactions ORDER BY created_at DESC").fetchall()
            return {"transactions": rows}
    else:
        with sqlite3.connect(DB_PATH) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM transactions ORDER BY created_at DESC").fetchall()
            return {"transactions": [dict(row) for row in rows]}