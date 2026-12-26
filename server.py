import os
import json
import base64
import hashlib
import secrets
import sqlite3
from datetime import datetime
import httpx
import psycopg
from psycopg.rows import dict_row
import stripe
from fastapi import FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

app = FastAPI(
    title="VOICE PAY Unified Payment Orchestrator",
    version="2.0.0",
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

DATABASE_URL = os.getenv("DATABASE_URL", "")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

DB_PATH = os.getenv("DB_PATH", "voicepay_ledger.db")

# ==============================================================================
# DATABASE INITIALIZATION (USERS + PER-USER TRANSACTIONS)
# ==============================================================================
def init_db():
    users_sql = """
        CREATE TABLE IF NOT EXISTS users (
            phone TEXT PRIMARY KEY,
            full_name TEXT NOT NULL,
            pin_hash TEXT NOT NULL,
            api_token TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """
    tx_sql = """
        CREATE TABLE IF NOT EXISTS transactions (
            tx_id TEXT PRIMARY KEY,
            owner_phone TEXT NOT NULL DEFAULT 'PUBLIC',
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
            conn.execute(users_sql)
            conn.execute(tx_sql)
            conn.execute("ALTER TABLE transactions ADD COLUMN IF NOT EXISTS owner_phone TEXT NOT NULL DEFAULT 'PUBLIC'")
    else:
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(users_sql)
            conn.execute(tx_sql)

init_db()

# ==============================================================================
# AUTHENTICATION & HELPERS
# ==============================================================================
def normalize_ke_phone(raw: str) -> str:
    digits = "".join(ch for ch in raw if ch.isdigit())
    if digits.startswith("0") and len(digits) == 10:
        return "254" + digits[1:]
    if digits.startswith("7") or digits.startswith("1"):
        return "254" + digits
    return digits

def hash_pin(phone: str, pin: str) -> str:
    return hashlib.sha256(f"{phone}:{pin}:VOICEPAY_SALT".encode()).hexdigest()

def verify_bearer_token(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Bearer token")
    token = authorization.removeprefix("Bearer ").strip()
    if DATABASE_URL:
        with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
            row = conn.execute("SELECT phone FROM users WHERE api_token = %s", (token,)).fetchone()
    else:
        with sqlite3.connect(DB_PATH) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT phone FROM users WHERE api_token = ?", (token,)).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="Invalid or expired session token")
    return row["phone"]

def save_tx(tx_id: str, owner_phone: str, rail: str, status: str, phone: str | None, amount: float, currency: str, raw_json: str):
    now = datetime.utcnow().isoformat()
    if DATABASE_URL:
        with psycopg.connect(DATABASE_URL) as conn:
            conn.execute(
                """
                INSERT INTO transactions (tx_id, owner_phone, rail, status, phone, amount, currency, raw_json, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (tx_id) DO UPDATE SET status = EXCLUDED.status, raw_json = EXCLUDED.raw_json
                """,
                (tx_id, owner_phone, rail, status, phone, amount, currency, raw_json, now),
            )
    else:
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO transactions (tx_id, owner_phone, rail, status, phone, amount, currency, raw_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (tx_id, owner_phone, rail, status, phone, amount, currency, raw_json, now),
            )

def update_tx_status(tx_id: str, status: str, raw_json: str):
    if DATABASE_URL:
        with psycopg.connect(DATABASE_URL) as conn:
            conn.execute("UPDATE transactions SET status = %s, raw_json = %s WHERE tx_id = %s", (status, raw_json, tx_id))
    else:
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("UPDATE transactions SET status = ?, raw_json = ? WHERE tx_id = ?", (status, raw_json, tx_id))

async def get_mpesa_access_token() -> str:
    credentials = f"{MPESA_CONSUMER_KEY}:{MPESA_CONSUMER_SECRET}"
    encoded = base64.b64encode(credentials.encode()).decode()
    url = f"{MPESA_BASE}/oauth/v1/generate?grant_type=client_credentials"
    async with httpx.AsyncClient(timeout=20.0) as client:
        response = await client.get(url, headers={"Authorization": f"Basic {encoded}"})
        if response.status_code != 200:
            raise HTTPException(status_code=502, detail=f"Daraja OAuth failed ({response.status_code}): {response.text}")
        return response.json()["access_token"]

# ==============================================================================
# REQUEST MODELS
# ==============================================================================
class AuthLoginRequest(BaseModel):
    phone_number: str = Field(..., example="0711679892")
    pin: str = Field(..., min_length=4, max_length=6, example="1234")
    full_name: str = Field(default="VOICE PAY User", example="Breeny Omondi")

class MpesaStkRequest(BaseModel):
    phone_number: str = Field(..., example="254711679892")
    amount: int = Field(..., gt=0, example=1)
    account_reference: str = Field(default="VOICEPAY01", example="VOICEPAY01")
    transaction_desc: str = Field(default="VOICE PAY Transfer", example="VOICE PAY Transfer")

# ==============================================================================
# ENDPOINTS
# ==============================================================================
@app.get("/")
async def health_check():
    return {
        "status": "online",
        "service": "VOICE PAY Wallet API",
        "version": "2.0.0",
        "database": "postgresql" if DATABASE_URL else "sqlite",
        "auth": "bearer_token_enabled",
    }

@app.post("/api/v1/auth/login")
async def login_or_register(payload: AuthLoginRequest):
    phone = normalize_ke_phone(payload.phone_number)
    if len(phone) < 10:
        raise HTTPException(status_code=400, detail="Enter a valid Kenyan phone number")
    pin_digest = hash_pin(phone, payload.pin)
    new_token = secrets.token_urlsafe(32)
    now = datetime.utcnow().isoformat()

    if DATABASE_URL:
        with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
            existing = conn.execute("SELECT * FROM users WHERE phone = %s", (phone,)).fetchone()
            if existing:
                if existing["pin_hash"] != pin_digest:
                    raise HTTPException(status_code=401, detail="Incorrect 4-digit PIN for this phone number")
                conn.execute("UPDATE users SET api_token = %s WHERE phone = %s", (new_token, phone))
                name = existing["full_name"]
            else:
                name = payload.full_name.strip() or "VOICE PAY User"
                conn.execute(
                    "INSERT INTO users (phone, full_name, pin_hash, api_token, created_at) VALUES (%s, %s, %s, %s, %s)",
                    (phone, name, pin_digest, new_token, now),
                )
    else:
        with sqlite3.connect(DB_PATH) as conn:
            conn.row_factory = sqlite3.Row
            existing = conn.execute("SELECT * FROM users WHERE phone = ?", (phone,)).fetchone()
            if existing:
                if existing["pin_hash"] != pin_digest:
                    raise HTTPException(status_code=401, detail="Incorrect 4-digit PIN for this phone number")
                conn.execute("UPDATE users SET api_token = ? WHERE phone = ?", (new_token, phone))
                name = existing["full_name"]
            else:
                name = payload.full_name.strip() or "VOICE PAY User"
                conn.execute(
                    "INSERT INTO users (phone, full_name, pin_hash, api_token, created_at) VALUES (?, ?, ?, ?, ?)",
                    (phone, name, pin_digest, new_token, now),
                )

    return {"token": new_token, "phone": phone, "full_name": name}

@app.post("/api/v1/mpesa/stkpush")
async def trigger_mpesa_stk_push(payload: MpesaStkRequest, authorization: str | None = Header(default=None)):
    owner_phone = verify_bearer_token(authorization)
    target_phone = normalize_ke_phone(payload.phone_number)
    token = await get_mpesa_access_token()
    timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
    password = base64.b64encode(f"{MPESA_SHORTCODE}{MPESA_PASSKEY}{timestamp}".encode()).decode()

    stk_body = {
        "BusinessShortCode": MPESA_SHORTCODE,
        "Password": password,
        "Timestamp": timestamp,
        "TransactionType": "CustomerPayBillOnline",
        "Amount": payload.amount,
        "PartyA": target_phone,
        "PartyB": MPESA_SHORTCODE,
        "PhoneNumber": target_phone,
        "CallBackURL": f"{PUBLIC_CALLBACK_URL}/api/v1/mpesa/callback",
        "AccountReference": payload.account_reference,
        "TransactionDesc": payload.transaction_desc,
    }

    async with httpx.AsyncClient(timeout=25.0) as client:
        response = await client.post(
            f"{MPESA_BASE}/mpesa/stkpush/v1/processrequest",
            json=stk_body,
            headers={"Authorization": f"Bearer {token}"},
        )
        data = response.json()
        if response.status_code != 200:
            raise HTTPException(status_code=response.status_code, detail=data)

        checkout_id = data.get("CheckoutRequestID", timestamp)
        save_tx(checkout_id, owner_phone, "MPESA", "PENDING", target_phone, payload.amount, "KES", json.dumps(data))
        return data

@app.post("/api/v1/mpesa/callback")
async def mpesa_callback(body: dict):
    stk_callback = body.get("Body", {}).get("stkCallback", {})
    checkout_id = stk_callback.get("CheckoutRequestID")
    result_code = stk_callback.get("ResultCode")
    if checkout_id:
        update_tx_status(checkout_id, "SUCCESS" if result_code == 0 else "FAILED", json.dumps(stk_callback))
    return {"ResultCode": 0, "ResultDesc": "Accepted"}

@app.get("/api/v1/ledger")
async def get_ledger(authorization: str | None = Header(default=None)):
    owner_phone = verify_bearer_token(authorization)
    if DATABASE_URL:
        with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
            rows = conn.execute(
                "SELECT * FROM transactions WHERE owner_phone = %s ORDER BY created_at DESC",
                (owner_phone,),
            ).fetchall()
            return {"transactions": rows}
    else:
        with sqlite3.connect(DB_PATH) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM transactions WHERE owner_phone = ? ORDER BY created_at DESC",
                (owner_phone,),
            ).fetchall()
            return {"transactions": [dict(row) for row in rows]}