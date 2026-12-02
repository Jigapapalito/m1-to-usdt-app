


from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import smtplib
import sqlite3
import time

from contextlib import contextmanager
from email.message import EmailMessage
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Header, HTTPException, Request, Response
from pydantic import BaseModel, Field


router = APIRouter()

DB_PATH = Path(os.getenv("AUTH_DB_PATH", "admin_auth.sqlite3"))

ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "").strip().lower()
BOOTSTRAP_SECRET = os.getenv("BOOTSTRAP_SECRET", "")
SESSION_SECRET = os.getenv("SESSION_SECRET", "")

COOKIE_NAME = "m1_admin_session"
OTP_TTL_SECONDS = 600
SESSION_TTL_SECONDS = 8 * 60 * 60
MAX_FAILURES = 5
LOCK_SECONDS = 15 * 60


@contextmanager
def db():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def init():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    with db() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS admin (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                email TEXT NOT NULL,
                pin_salt TEXT NOT NULL,
                pin_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS challenges (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                code_hash TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS throttle (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                failures INTEGER NOT NULL DEFAULT 0,
                locked_until INTEGER NOT NULL DEFAULT 0
            )
        """)

        connection.execute("""
            INSERT OR IGNORE INTO throttle (id, failures, locked_until)
            VALUES (1, 0, 0)
        """)


def configured():
    if not ADMIN_EMAIL:
        raise HTTPException(
            status_code=503,
            detail="ADMIN_EMAIL is not configured."
        )

    if not BOOTSTRAP_SECRET:
        raise HTTPException(
            status_code=503,
            detail="BOOTSTRAP_SECRET is not configured."
        )

    if len(SESSION_SECRET.encode()) < 32:
        raise HTTPException(
            status_code=503,
            detail="SESSION_SECRET must contain at least 32 bytes."
        )


def hash_pin(pin: str, salt: str) -> str:
    result = hashlib.pbkdf2_hmac(
        "sha256",
        pin.encode(),
        bytes.fromhex(salt),
        310_000
    )
    return result.hex()


def send_code(code: str):
    host = os.getenv("SMTP_HOST", "")
    user = os.getenv("SMTP_USER", "")
    password = os.getenv("SMTP_PASSWORD", "")
    sender = os.getenv("SMTP_FROM", "")
    port = int(os.getenv("SMTP_PORT", "587"))

    if not all([host, user, password, sender]):
        raise HTTPException(
            status_code=503,
            detail="Email delivery is not configured."
        )

    message = EmailMessage()
    message["Subject"] = "Your M1 Admin Verification Code"
    message["From"] = sender
    message["To"] = ADMIN_EMAIL
    message.set_content(
        f"Your M1 admin verification code is: {code}\n\n"
        f"This code expires in 10 minutes. "
        f"If you did not request it, ignore this email."
    )

    try:
        with smtplib.SMTP(host, port, timeout=20) as server:
            server.starttls()
            server.login(user, password)
            server.send_message(message)
    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Unable to send verification email."
        )


def make_session_token() -> str:
    expires = int(time.time()) + SESSION_TTL_SECONDS
    nonce = secrets.token_urlsafe(24)
    payload = f"{expires}.{nonce}"

    signature = hmac.new(
        SESSION_SECRET.encode(),
        payload.encode(),
        hashlib.sha256
    ).hexdigest()

    return f"{payload}.{signature}"


def valid_session(token: Optional[str]) -> bool:
    if not token or len(SESSION_SECRET.encode()) < 32:
        return False

    try:
        expires, nonce, signature = token.split(".", 2)
        payload = f"{expires}.{nonce}"

        expected = hmac.new(
            SESSION_SECRET.encode(),
            payload.encode(),
            hashlib.sha256
        ).hexdigest()

        return (
            int(expires) > int(time.time())
            and hmac.compare_digest(signature, expected)
        )
    except (ValueError, TypeError):
        return False


def require_admin(request: Request):
    configured()

    token = request.cookies.get(COOKIE_NAME)

    if not valid_session(token):
        raise HTTPException(
            status_code=401,
            detail="Admin login required."
        )

    return True


class PinRequest(BaseModel):
    pin: str = Field(min_length=6, max_length=12)


class VerifyRequest(BaseModel):
    code: str = Field(min_length=6, max_length=6)


@router.post("/auth/enroll")
def enroll(
    data: PinRequest,
    x_bootstrap_secret: str = Header(default="")
):
    configured()

    if not hmac.compare_digest(
        x_bootstrap_secret,
        BOOTSTRAP_SECRET
    ):
        raise HTTPException(
            status_code=403,
            detail="Invalid bootstrap authorization."
        )

    if not data.pin.isdigit():
        raise HTTPException(
            status_code=400,
            detail="PIN must contain digits only."
        )

    salt = secrets.token_hex(16)
    pin_hash = hash_pin(data.pin, salt)

    with db() as connection:
        existing = connection.execute(
            "SELECT id FROM admin WHERE id = 1"
        ).fetchone()

        if existing:
            raise HTTPException(
                status_code=409,
                detail="Admin account has already been enrolled."
            )

        connection.execute(
            """
            INSERT INTO admin
            (id, email, pin_salt, pin_hash, created_at)
            VALUES (1, ?, ?, ?, ?)
            """,
            (ADMIN_EMAIL, salt, pin_hash, int(time.time()))
        )

    return {"status": "ADMIN_ENROLLED"}


@router.post("/auth/login")
def login(data: PinRequest):
    configured()

    now = int(time.time())
    locked = False
    valid = False

    with db() as connection:
        throttle = connection.execute(
            "SELECT failures, locked_until FROM throttle WHERE id = 1"
        ).fetchone()

        if throttle and throttle["locked_until"] > now:
            locked = True
        else:
            admin = connection.execute(
                "SELECT pin_salt, pin_hash FROM admin WHERE id = 1"
            ).fetchone()

            if admin:
                attempted_hash = hash_pin(
                    data.pin,
                    admin["pin_salt"]
                )

                valid = hmac.compare_digest(
                    attempted_hash,
                    admin["pin_hash"]
                )

            if valid:
                connection.execute(
                    "UPDATE throttle SET failures = 0, locked_until = 0 WHERE id = 1"
                )
            else:
                failures = (throttle["failures"] if throttle else 0) + 1
                locked_until = (
                    now + LOCK_SECONDS
                    if failures >= MAX_FAILURES
                    else 0
                )

                connection.execute(
                    """
                    UPDATE throttle
                    SET failures = ?, locked_until = ?
                    WHERE id = 1
                    """,
                    (failures, locked_until)
                )

    if locked:
        raise HTTPException(
            status_code=429,
            detail="Too many attempts. Please try again later."
        )

    if not valid:
        raise HTTPException(
            status_code=401,
            detail="Incorrect PIN."
        )

    code = f"{secrets.randbelow(1_000_000):06d}"
    code_hash = hashlib.sha256(code.encode()).hexdigest()

    with db() as connection:
        connection.execute(
            """
            INSERT OR REPLACE INTO challenges
            (id, code_hash, expires_at, attempts)
            VALUES (1, ?, ?, 0)
            """,
            (code_hash, now + OTP_TTL_SECONDS)
        )

    send_code(code)

    return {"status": "VERIFICATION_CODE_SENT"}


@router.post("/auth/verify")
def verify(data: VerifyRequest, response: Response):
    configured()

    now = int(time.time())
    accepted = False
    failure = None

    attempted_hash = hashlib.sha256(
        data.code.encode()
    ).hexdigest()

    with db() as connection:
        challenge = connection.execute(
            "SELECT code_hash, expires_at, attempts FROM challenges WHERE id = 1"
        ).fetchone()

        if not challenge:
            failure = "No active verification request."

        elif challenge["expires_at"] < now:
            connection.execute(
                "DELETE FROM challenges WHERE id = 1"
            )
            failure = "Verification code has expired."

        elif challenge["attempts"] >= 5:
            connection.execute(
                "DELETE FROM challenges WHERE id = 1"
            )
            failure = "Too many verification attempts."

        elif hmac.compare_digest(
            attempted_hash,
            challenge["code_hash"]
        ):
            connection.execute(
                "DELETE FROM challenges WHERE id = 1"
            )
            accepted = True

        else:
            connection.execute(
                "UPDATE challenges SET attempts = attempts + 1 WHERE id = 1"
            )
            failure = "Incorrect verification code."

    if not accepted:
        raise HTTPException(
            status_code=401,
            detail=failure
        )

    response.set_cookie(
        key=COOKIE_NAME,
        value=make_session_token(),
        httponly=True,
        secure=True,
        samesite="strict",
        max_age=SESSION_TTL_SECONDS,
        path="/"
    )

    return {"status": "SIGNED_IN"}


@router.get("/auth/me")
def me(_: bool = __import__("fastapi").Depends(require_admin)):
    return {
        "status": "AUTHENTICATED",
        "email": ADMIN_EMAIL
    }


@router.post("/auth/logout")
def logout(response: Response):
    response.delete_cookie(
        key=COOKIE_NAME,
        path="/",
        secure=True,
        httponly=True,
        samesite="strict"
    )

    return {"status": "SIGNED_OUT"}


init()
