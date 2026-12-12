
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
import urllib.request

from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row

from fastapi import APIRouter, Header, HTTPException, Request, Response
from pydantic import BaseModel, Field


router = APIRouter()

DATABASE_URL = os.getenv("AUTH_DATABASE_URL", "").strip()
ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "").strip().lower()
BOOTSTRAP_SECRET = os.getenv("BOOTSTRAP_SECRET", "")
SESSION_SECRET = os.getenv("SESSION_SECRET", "")

COOKIE_NAME = "m1_admin_session"

OTP_TTL = 600
SESSION_TTL = 8 * 60 * 60
MAX_FAILURES = 5
LOCK_SECONDS = 15 * 60
MAX_OTP_ATTEMPTS = 5


@contextmanager
def db():
    if not DATABASE_URL:
        raise RuntimeError("AUTH_DATABASE_URL is not configured.")

    connection = psycopg.connect(
        DATABASE_URL,
        row_factory=dict_row,
    )

    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def init():
    with db() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS admin (
                id SMALLINT PRIMARY KEY CHECK (id = 1),
                pin_salt TEXT NOT NULL,
                pin_hash TEXT NOT NULL,
                created_at DOUBLE PRECISION NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS challenges (
                id SMALLINT PRIMARY KEY CHECK (id = 1),
                code_hash TEXT NOT NULL,
                expires_at DOUBLE PRECISION NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS throttle (
                id SMALLINT PRIMARY KEY CHECK (id = 1),
                failures INTEGER NOT NULL DEFAULT 0,
                locked_until DOUBLE PRECISION NOT NULL DEFAULT 0
            )
        """)

        connection.execute("""
            INSERT INTO throttle (id, failures, locked_until)
            VALUES (1, 0, 0)
            ON CONFLICT (id) DO NOTHING
        """)


def configured():
    return (
        bool(ADMIN_EMAIL)
        and len(BOOTSTRAP_SECRET) >= 32
        and len(SESSION_SECRET) >= 32
    )


def hash_pin(pin: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256",
        pin.encode(),
        bytes.fromhex(salt),
        310_000,
    ).hex()


def hash_code(code: str) -> str:
    return hmac.new(
        SESSION_SECRET.encode(),
        code.encode(),
        hashlib.sha256,
    ).hexdigest()


def make_session() -> str:
    expires = str(int(time.time()) + SESSION_TTL)
    nonce = secrets.token_urlsafe(24)
    message = f"{expires}.{nonce}"

    signature = hmac.new(
        SESSION_SECRET.encode(),
        message.encode(),
        hashlib.sha256,
    ).hexdigest()

    return f"{message}.{signature}"


def valid_session(token: str | None) -> bool:
    if not token or not SESSION_SECRET:
        return False

    try:
        expires, nonce, signature = token.split(".", 2)

        if int(expires) < int(time.time()):
            return False

        message = f"{expires}.{nonce}"

        expected = hmac.new(
            SESSION_SECRET.encode(),
            message.encode(),
            hashlib.sha256,
        ).hexdigest()

        return hmac.compare_digest(signature, expected)

    except (ValueError, TypeError):
        return False


def require_admin(request: Request):
    token = request.cookies.get(COOKIE_NAME)

    if not valid_session(token):
        raise HTTPException(
            status_code=401,
            detail="Administrator login required.",
        )

    return True


def send_code(code: str):
    api_key = os.getenv("RESEND_API_KEY", "").strip()

    if not api_key or not ADMIN_EMAIL:
        raise HTTPException(
            status_code=503,
            detail="Email delivery is not configured.",
        )

    payload = {
        "from": "M1 Admin <onboarding@resend.dev>",
        "to": [ADMIN_EMAIL],
        "subject": "M1 Admin Verification Code",
        "text": (
            f"Your M1 administrator verification code is: {code}\n\n"
            "This code expires in 10 minutes. "
            "If you did not request it, ignore this email."
        ),
    }

    request = urllib.request.Request(
        "https://api.resend.com/emails",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            if response.status not in (200, 201):
                raise RuntimeError("Email request failed.")

    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Unable to send verification email.",
        )


class PinRequest(BaseModel):
    pin: str = Field(min_length=6, max_length=12)


class VerifyRequest(BaseModel):
    code: str = Field(min_length=6, max_length=6)


@router.post("/auth/enroll")
def enroll(
    data: PinRequest,
    x_bootstrap_secret: str = Header(default=""),
):
    if not configured():
        raise HTTPException(
            status_code=503,
            detail="Authentication configuration is incomplete.",
        )

    if not hmac.compare_digest(
        x_bootstrap_secret,
        BOOTSTRAP_SECRET,
    ):
        raise HTTPException(
            status_code=403,
            detail="Invalid bootstrap authorization.",
        )

    if not data.pin.isdigit():
        raise HTTPException(
            status_code=400,
            detail="PIN must contain digits only.",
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
                detail="Administrator is already enrolled.",
            )

        connection.execute(
            """
            INSERT INTO admin (id, pin_salt, pin_hash, created_at)
            VALUES (1, %s, %s, %s)
            """,
            (salt, pin_hash, time.time()),
        )

    return {"status": "ADMIN_ENROLLED"}


@router.post("/auth/login")
def login(data: PinRequest):
    if not configured():
        raise HTTPException(
            status_code=503,
            detail="Authentication configuration is incomplete.",
        )

    now = time.time()
    login_error = None
    code = None

    with db() as connection:
        throttle = connection.execute(
            "SELECT failures, locked_until FROM throttle WHERE id = 1"
        ).fetchone()

        if throttle and throttle["locked_until"] > now:
            login_error = (
                429,
                "Login temporarily locked. Try again later.",
            )
        else:
            admin = connection.execute(
                "SELECT pin_salt, pin_hash FROM admin WHERE id = 1"
            ).fetchone()

            if not admin:
                login_error = (
                    401,
                    "Administrator has not enrolled.",
                )
            else:
                valid = False

                if data.pin.isdigit():
                    submitted_hash = hash_pin(
                        data.pin,
                        admin["pin_salt"],
                    )
                    valid = hmac.compare_digest(
                        submitted_hash,
                        admin["pin_hash"],
                    )

                if not valid:
                    failures = (
                        throttle["failures"] if throttle else 0
                    ) + 1

                    locked_until = (
                        now + LOCK_SECONDS
                        if failures >= MAX_FAILURES
                        else 0
                    )

                    connection.execute(
                        """
                        UPDATE throttle
                        SET failures = %s, locked_until = %s
                        WHERE id = 1
                        """,
                        (failures, locked_until),
                    )

                    login_error = (
                        401,
                        "Incorrect PIN.",
                    )
                else:
                    connection.execute(
                        """
                        UPDATE throttle
                        SET failures = 0, locked_until = 0
                        WHERE id = 1
                        """
                    )

                    code = f"{secrets.randbelow(1_000_000):06d}"

                    connection.execute(
                        """
                        INSERT INTO challenges
                            (id, code_hash, expires_at, attempts)
                        VALUES (1, %s, %s, 0)
                        ON CONFLICT (id) DO UPDATE SET
                            code_hash = EXCLUDED.code_hash,
                            expires_at = EXCLUDED.expires_at,
                            attempts = 0
                        """,
                        (hash_code(code), now + OTP_TTL),
                    )

    if login_error:
        raise HTTPException(
            status_code=login_error[0],
            detail=login_error[1],
        )

    send_code(code)

    return {"status": "VERIFICATION_CODE_SENT"}


@router.post("/auth/verify")
def verify(data: VerifyRequest, response: Response):
    if not configured():
        raise HTTPException(
            status_code=503,
            detail="Authentication configuration is incomplete.",
        )

    verification_error = None

    with db() as connection:
        challenge = connection.execute(
            """
            SELECT code_hash, expires_at, attempts
            FROM challenges
            WHERE id = 1
            """
        ).fetchone()

        if not challenge:
            verification_error = (
                401,
                "No active verification request.",
            )

        elif challenge["expires_at"] < time.time():
            connection.execute(
                "DELETE FROM challenges WHERE id = 1"
            )
            verification_error = (
                401,
                "Verification code has expired.",
            )

        elif challenge["attempts"] >= MAX_OTP_ATTEMPTS:
            connection.execute(
                "DELETE FROM challenges WHERE id = 1"
            )
            verification_error = (
                429,
                "Too many verification attempts.",
            )

        else:
            submitted_hash = hash_code(data.code)

            if not hmac.compare_digest(
                submitted_hash,
                challenge["code_hash"],
            ):
                connection.execute(
                    """
                    UPDATE challenges
                    SET attempts = attempts + 1
                    WHERE id = 1
                    """
                )
                verification_error = (
                    401,
                    "Incorrect verification code.",
                )
            else:
                connection.execute(
                    "DELETE FROM challenges WHERE id = 1"
                )

    if verification_error:
        raise HTTPException(
            status_code=verification_error[0],
            detail=verification_error[1],
        )

    response.set_cookie(
        key=COOKIE_NAME,
        value=make_session(),
        max_age=SESSION_TTL,
        httponly=True,
        secure=True,
        samesite="lax",
        path="/",
    )

    return {"status": "AUTHENTICATED"}


@router.get("/auth/me")
def me(request: Request):
    require_admin(request)

    return {
        "authenticated": True,
        "email": ADMIN_EMAIL,
    }


@router.post("/auth/logout")
def logout(response: Response):
    response.delete_cookie(
        key=COOKIE_NAME,
        path="/",
        secure=True,
        httponly=True,
        samesite="lax",
    )

    return {"status": "LOGGED_OUT"}


init()
