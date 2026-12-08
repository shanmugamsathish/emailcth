import base64
import hashlib
import html
import json
import os
import re
import secrets
import time
import traceback
from email.message import EmailMessage
from email.utils import formataddr
from pathlib import Path
from typing import List, Optional
from urllib.parse import quote, urlencode

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse

load_dotenv()

app = FastAPI(title="BulkEmail Python API (Gmail OAuth)")

raw_origins = os.getenv(
    "CLIENT_ORIGIN",
    "https://cth-bulk-email.web.app,http://localhost:3000",
)
allowed_origins = [origin.strip() for origin in raw_origins.split(",") if origin.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

EMAIL_REGEX = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
SEND_SCOPE = "https://www.googleapis.com/auth/gmail.send"
SETTINGS_BASIC_SCOPE = "https://www.googleapis.com/auth/gmail.settings.basic"
OAUTH_SCOPES = f"openid email {SEND_SCOPE} {SETTINGS_BASIC_SCOPE}"

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"
GMAIL_SEND_URL = "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"
GMAIL_SENDAS_URL = "https://gmail.googleapis.com/gmail/v1/users/me/settings/sendAs"

API_PORT = int(os.getenv("API_PORT", os.getenv("PORT", "8000")))
API_ORIGIN = os.getenv("API_ORIGIN", f"http://localhost:{API_PORT}").strip().rstrip("/")
REDIRECT_URI = f"{API_ORIGIN}/oauth/callback"

TOKEN_STORE_PATH = Path(
    os.getenv("OAUTH_STORE_PATH", Path(__file__).resolve().parent / "oauth_state.json")
)
PENDING_FLOWS: dict[str, tuple[float, str, dict]] = {}


def load_store() -> dict:
    if not TOKEN_STORE_PATH.is_file():
        return {"client": None, "account": None}
    try:
        data = json.loads(TOKEN_STORE_PATH.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {"client": None, "account": None}
        return {
            "client": data.get("client"),
            "account": data.get("account"),
        }
    except Exception:
        return {"client": None, "account": None}


def save_store(data: dict) -> None:
    TOKEN_STORE_PATH.parent.mkdir(parents=True, exist_ok=True)
    TOKEN_STORE_PATH.write_text(json.dumps(data, indent=2), encoding="utf-8")


def get_oauth_client() -> dict:
    store = load_store()
    client = store.get("client")
    if client and client.get("client_id") and client.get("client_secret"):
        return {
            "client_id": str(client["client_id"]).strip(),
            "client_secret": str(client["client_secret"]).strip(),
        }

    env_id = os.getenv("GOOGLE_CLIENT_ID", "").strip()
    env_secret = os.getenv("GOOGLE_CLIENT_SECRET", "").strip()
    if env_id and env_secret:
        return {"client_id": env_id, "client_secret": env_secret}

    raise RuntimeError("OAuth client not configured. Call POST /api/oauth/config first.")


def get_valid_access_token() -> tuple[str, str]:
    store = load_store()
    account = store.get("account")
    if not account or not account.get("tokens"):
        raise RuntimeError("No Gmail account connected. Start OAuth via /api/oauth/start.")

    client = get_oauth_client()
    tokens = dict(account["tokens"])
    connected_email = str(account.get("email", "")).strip().lower()

    if time.time() >= float(tokens.get("expires", 0)) - 60:
        refresh_token = tokens.get("refresh_token")
        if not refresh_token:
            raise RuntimeError(
                "Missing refresh_token. Reconnect Gmail account via /api/oauth/start."
            )

        resp = httpx.post(
            TOKEN_URL,
            data={
                "client_id": client["client_id"],
                "client_secret": client["client_secret"],
                "refresh_token": refresh_token,
                "grant_type": "refresh_token",
            },
            timeout=20,
        )
        if resp.is_error:
            raise RuntimeError(
                f"Token refresh failed ({resp.status_code}): {resp.text.strip()}"
            )
        refreshed = resp.json()
        old_refresh = tokens.get("refresh_token")
        tokens.update(refreshed)
        if not tokens.get("refresh_token") and old_refresh:
            tokens["refresh_token"] = old_refresh
        tokens["expires"] = time.time() + int(refreshed.get("expires_in", 3600))
        account["tokens"] = tokens
        store["account"] = account
        save_store(store)

    return connected_email, tokens["access_token"]


def fetch_gmail_signature(send_as_email: str, access_token: str) -> str:
    encoded_email = quote(send_as_email, safe="")
    url = f"{GMAIL_SENDAS_URL}/{encoded_email}"
    try:
        resp = httpx.get(
            url,
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=20,
        )
        if resp.is_error:
            print(f"SIGNATURE FETCH WARNING ({resp.status_code}): {resp.text.strip()}")
            return ""
        data = resp.json()
        sig = data.get("signature") or ""
        return sig.strip()
    except Exception as exc:
        print(f"SIGNATURE FETCH ERROR: {exc}")
        return ""


def build_raw_message(
    from_email: str,
    from_name: str,
    to_email: str,
    subject: str,
    body: str,
    html_body: str,
    signature_html: str,
    attachments: List[tuple],
) -> str:
    header_from = (
        formataddr((from_name.strip(), from_email))
        if from_name.strip()
        else from_email
    )

    msg = EmailMessage()
    msg["From"] = header_from
    msg["To"] = to_email
    msg["Subject"] = subject

    msg.set_content(body)

    if html_body.strip() or signature_html:
        body_section = (
            html_body.strip()
            if html_body.strip()
            else html.escape(body).replace("\r\n", "\n").replace("\n", "<br>\n")
        )
        sig_section = (
            f'<div style="margin-top: 16px;">{signature_html}</div>'
            if signature_html
            else ""
        )
        msg.add_alternative(
            f'<div style="line-height: 1.55;">{body_section}</div>{sig_section}',
            subtype="html",
        )

    for filename, content_type, data in attachments:
        if "/" in content_type:
            maintype, subtype = content_type.split("/", 1)
        else:
            maintype, subtype = "application", "octet-stream"
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=filename)

    raw_bytes = msg.as_bytes()
    return base64.urlsafe_b64encode(raw_bytes).decode("ascii")


def send_gmail_api_email(
    from_email: str,
    from_name: str,
    to_email: str,
    subject: str,
    body: str,
    html_body: str,
    attachments: List[tuple],
) -> dict:
    connected_email, access_token = get_valid_access_token()
    requested_from = from_email.strip().lower()

    if requested_from and requested_from != connected_email:
        raise RuntimeError(
            f"Connected Gmail account is '{connected_email}', which cannot send directly as '{from_email.strip()}'. "
            f"Reconnect '{from_email.strip()}' via /api/oauth/start or leave From Email blank to use '{connected_email}'."
        )

    signature_html = fetch_gmail_signature(connected_email, access_token)

    encoded_raw = build_raw_message(
        from_email=connected_email,
        from_name=from_name,
        to_email=to_email,
        subject=subject,
        body=body,
        html_body=html_body,
        signature_html=signature_html,
        attachments=attachments,
    )

    resp = httpx.post(
        GMAIL_SEND_URL,
        headers={"Authorization": f"Bearer {access_token}"},
        json={"raw": encoded_raw},
        timeout=30,
    )
    if resp.is_error:
        detail = resp.text.strip()
        print(f"GMAIL SEND ERROR ({resp.status_code}): {detail}")
        raise RuntimeError(f"Gmail API error ({resp.status_code}): {detail}")
    return resp.json()


@app.get("/api/health")
def health_check():
    return {"ok": True, "service": "bulkemail-python-api-oauth"}


@app.get("/api/oauth/status")
def oauth_status():
    store = load_store()
    client = store.get("client")
    account = store.get("account")
    return {
        "client_configured": bool(
            client and client.get("client_id") and client.get("client_secret")
        ),
        "connected": bool(account and account.get("email")),
        "email": account.get("email") if account else None,
        "redirect_uri": REDIRECT_URI,
    }


@app.get("/api/oauth/signature")
def oauth_signature():
    try:
        connected_email, access_token = get_valid_access_token()
        signature_html = fetch_gmail_signature(connected_email, access_token)
        return {
            "success": True,
            "email": connected_email,
            "has_signature": bool(signature_html),
            "signature_html": signature_html,
        }
    except Exception as exc:
        return JSONResponse(
            status_code=400,
            content={"success": False, "error": str(exc)},
        )


@app.post("/api/oauth/disconnect")
def oauth_disconnect():
    store = load_store()
    store["account"] = None
    save_store(store)
    return {"success": True, "message": "Disconnected Gmail account."}


@app.post("/api/oauth/config")
async def oauth_config(request: Request):
    payload = await request.json()
    installed = payload.get("installed") if isinstance(payload, dict) else None
    source = installed if isinstance(installed, dict) else payload

    if not isinstance(source, dict):
        return JSONResponse(
            status_code=400, content={"success": False, "error": "Invalid client JSON."}
        )

    client_id = str(source.get("client_id", "")).strip()
    client_secret = str(source.get("client_secret", "")).strip()
    if not client_id or not client_secret:
        return JSONResponse(
            status_code=400,
            content={
                "success": False,
                "error": "client_id and client_secret are required.",
            },
        )

    store = load_store()
    store["client"] = {"client_id": client_id, "client_secret": client_secret}
    save_store(store)
    return {"success": True, "message": "OAuth client saved."}


@app.post("/api/oauth/start")
def oauth_start():
    try:
        client = get_oauth_client()
        now = time.time()
        for key in list(PENDING_FLOWS):
            if PENDING_FLOWS[key][0] < now:
                PENDING_FLOWS.pop(key, None)

        state = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(64)
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
            .decode("ascii")
            .rstrip("=")
        )
        PENDING_FLOWS[state] = (now + 600, verifier, client)

        auth_url = AUTH_URL + "?" + urlencode(
            {
                "client_id": client["client_id"],
                "redirect_uri": REDIRECT_URI,
                "response_type": "code",
                "scope": OAUTH_SCOPES,
                "state": state,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "access_type": "offline",
                "prompt": "consent select_account",
            }
        )
        return {"success": True, "url": auth_url, "redirect_uri": REDIRECT_URI}
    except Exception as exc:
        traceback.print_exc()
        return JSONResponse(
            status_code=400, content={"success": False, "error": str(exc)}
        )


@app.get("/oauth/callback", response_class=HTMLResponse)
def oauth_callback(state: str = "", code: str = "", error: str = ""):
    if error:
        return HTMLResponse(f"<h3>OAuth Error</h3><p>{html.escape(error)}</p>", status_code=400)

    flow = PENDING_FLOWS.pop(state, None)
    if not flow or flow[0] < time.time() or not code:
        return HTMLResponse(
            "<h3>Invalid or expired OAuth state/code.</h3>", status_code=400
        )

    _, verifier, client = flow
    try:
        token_resp = httpx.post(
            TOKEN_URL,
            data={
                "client_id": client["client_id"],
                "client_secret": client["client_secret"],
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "code_verifier": verifier,
                "grant_type": "authorization_code",
            },
            timeout=20,
        )
        token_resp.raise_for_status()
        tokens = token_resp.json()
        existing_account = load_store().get("account") or {}
        existing_tokens = existing_account.get("tokens") or {}
        if not tokens.get("refresh_token") and existing_tokens.get("refresh_token"):
            tokens["refresh_token"] = existing_tokens["refresh_token"]
        tokens["expires"] = time.time() + int(tokens.get("expires_in", 3600))

        userinfo_resp = httpx.get(
            USERINFO_URL,
            headers={"Authorization": f"Bearer {tokens['access_token']}"},
            timeout=20,
        )
        userinfo_resp.raise_for_status()
        profile = userinfo_resp.json()
        email = str(profile.get("email", "")).strip().lower()
        if not email:
            raise ValueError("Could not read email address from Google profile.")

        store = load_store()
        store["account"] = {"email": email, "tokens": tokens}
        save_store(store)

        safe_email = html.escape(email)
        return HTMLResponse(
            f"<h3>Gmail Connected</h3><p>Authenticated as <strong>{safe_email}</strong>. "
            f"You can close this tab and return to your app.</p>"
        )
    except Exception as exc:
        traceback.print_exc()
        return HTMLResponse(
            f"<h3>OAuth Exchange Failed</h3><p>{html.escape(str(exc))}</p>", status_code=500
        )


@app.post("/api/send-email")
async def send_email(
    fromEmail: str = Form(""),
    fromName: str = Form(""),
    toEmail: str = Form(...),
    subject: str = Form(...),
    body: str = Form(...),
    htmlBody: str = Form(""),
    attachments: Optional[List[UploadFile]] = File(default=None),
):
    to_clean = toEmail.strip()
    subject_clean = subject.strip()

    if not to_clean or not subject_clean or not body:
        return JSONResponse(
            status_code=400,
            content={
                "success": False,
                "error": "toEmail, subject, and body are required.",
            },
        )

    if not EMAIL_REGEX.match(to_clean):
        return JSONResponse(
            status_code=400,
            content={"success": False, "error": f"Invalid recipient email: {to_clean}"},
        )

    parsed_attachments = []
    for file in attachments or []:
        raw_bytes = await file.read()
        if len(raw_bytes) > 15 * 1024 * 1024:
            return JSONResponse(
                status_code=400,
                content={
                    "success": False,
                    "error": f"Attachment '{file.filename}' exceeds the 15 MB limit.",
                },
            )
        parsed_attachments.append(
            (
                file.filename or "attachment",
                file.content_type or "application/octet-stream",
                raw_bytes,
            )
        )

    try:
        result = send_gmail_api_email(
            from_email=fromEmail.strip(),
            from_name=fromName,
            to_email=to_clean,
            subject=subject_clean,
            body=body,
            html_body=htmlBody,
            attachments=parsed_attachments,
        )
        return {"success": True, "id": result.get("id")}
    except Exception as exc:
        traceback.print_exc()
        return JSONResponse(
            status_code=500,
            content={"success": False, "error": str(exc)},
        )