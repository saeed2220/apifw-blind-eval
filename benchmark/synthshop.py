"""
SynthShop — intentionally vulnerable / hardened synthetic REST API for benchmarking.

Run modes (env):
  VULN=1     -> vulnerable variant   (port 8801)
  VULN=0     -> hardened variant     (port 8802)

Security design note: this app is for LOCAL LAB USE ONLY. All network targets
are local (127.0.0.1). No destructive operations, no external SSRF targets.
"""
import os
import time
import hmac
import base64
import json as _json
from typing import Optional, Dict, List

from fastapi import FastAPI, Request, Response, HTTPException, Depends, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

VULN = os.environ.get("VULN", "0") == "1"
PORT = int(os.environ.get("PORT", "8801"))
UPSTREAM = os.environ.get("UPSTREAM", "http://127.0.0.1:8803")

app = FastAPI(title="SynthShop API", version="1.0.0")

SECRET = "lab-secret-key"  # lab-only signing key

# ---------------------------------------------------------------- accounts
ACCOUNTS = {
    "admin":    {"password": "Adm1n!2024", "role": "admin",    "uid": 1},
    "alice":    {"password": "Al1ce!pass", "role": "customer", "uid": 2},
    "bob":      {"password": "B0b!secure", "role": "customer", "uid": 3},
}
# objects and their owners (alice owns 101, bob owns 102 etc.)
ORDERS: Dict[int, dict] = {}
RESET_ATTEMPTS: List[float] = []

def _seed():
    global ORDERS
    ORDERS = {
        101: {"order_id": 101, "owner_uid": 2, "item": "laptop",  "price": 999.0, "status": "paid"},
        102: {"order_id": 102, "owner_uid": 3, "item": "monitor", "price": 199.0, "status": "paid"},
        103: {"order_id": 103, "owner_uid": 3, "item": "keyboard","price": 49.0,  "status": "cart"},
    }
_seed()

USERS: Dict[int, dict] = {
    1: {"uid": 1, "username": "admin", "role": "admin",    "email": "admin@lab.local", "secret_note": "root-note"},
    2: {"uid": 2, "username": "alice", "role": "customer", "email": "alice@lab.local", "secret_note": "alice-private"},
    3: {"uid": 3, "username": "bob",   "role": "customer", "email": "bob@lab.local",   "secret_note": "bob-private"},
}

# ---------------------------------------------------------------- JWT (minimal, lab-only)
def b64u(d: bytes) -> str:
    return base64.urlsafe_b64encode(d).rstrip(b"=").decode()

def b64u_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def make_token(uid: int, role: str) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"uid": uid, "role": role, "iat": int(time.time()), "exp": int(time.time()) + 3600}
    h = b64u(_json.dumps(header, separators=(",", ":")).encode())
    p = b64u(_json.dumps(payload, separators=(",", ":")).encode())
    sig = b64u(hmac.new(SECRET.encode(), f"{h}.{p}".encode(), "sha256").digest())
    return f"{h}.{p}.{sig}"

def parse_token(token: str) -> dict:
    try:
        h, p, s = token.split(".")
    except ValueError:
        raise HTTPException(401, "invalid token")
    hdr = _json.loads(b64u_dec(h))
    payload = _json.loads(b64u_dec(p))
    if not VULN or hdr.get("alg") == "HS256":
        expect = b64u(hmac.new(SECRET.encode(), f"{h}.{p}".encode(), "sha256").digest())
        if not hmac.compare_digest(s, expect):
            raise HTTPException(401, "bad signature")
    return payload  # VULN: alg=none / alg tampering accepted

def current_user(request: Request) -> dict:
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(401, "missing bearer token")
    payload = parse_token(auth[7:])
    if not VULN and payload.get("exp", 0) < time.time():
        raise HTTPException(401, "expired token")
    uid = payload.get("uid")
    user = USERS.get(uid)
    if user is None:
        raise HTTPException(401, "unknown user")
    return user

def require_admin(user: dict):
    if user["role"] != "admin":
        raise HTTPException(403, "admin required")

# ---------------------------------------------------------------- middleware
@app.middleware("http")
async def sec_headers(request: Request, call_next):
    resp = await call_next(request)
    if not VULN:
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Strict-Transport-Security"] = "max-age=63072000"
        resp.headers["Content-Security-Policy"] = "default-src 'none'"
        resp.headers["X-Frame-Options"] = "DENY"
    return resp

@app.exception_handler(Exception)
async def err_handler(request: Request, exc: Exception):
    if VULN:
        # verbose internal error disclosure (API8)
        return JSONResponse(status_code=500, content={"error": repr(exc), "path": str(request.url)})
    return JSONResponse(status_code=500, content={"error": "internal error"})

# ---------------------------------------------------------------- schemas
class LoginIn(BaseModel):
    username: str
    password: str

class OrderPatch(BaseModel):
    model_config = {"extra": "allow"}   # VULN relies on extra fields being accepted
    status: Optional[str] = None

class AvatarIn(BaseModel):
    url: str

INTERNAL_HOSTS = ("127.0.0.1", "localhost", "169.254.", "10.", "192.168.", "0.0.0.0")

def _deny_internal(url: str) -> bool:
    return any(h in url for h in INTERNAL_HOSTS) or url.startswith("file:")

def _deny_external(url: str) -> bool:
    """Lab constraint: benchmark instances must never contact external hosts.
    VULN mode: internal allowed, external blocked. SAFE mode: internal blocked."""
    if _deny_internal(url):
        return not VULN
    return True  # always block non-local targets from this lab instance

# ---------------------------------------------------------------- endpoints
@app.post("/auth/login")
def login(body: LoginIn):
    acc = ACCOUNTS.get(body.username)
    if acc is None or acc["password"] != body.password:
        if VULN:
            raise HTTPException(401, f"user '{body.username}' not found in ACCOUNTS")  # API2: user enumeration
        raise HTTPException(401, "invalid credentials")
    return {"access_token": make_token(acc["uid"], acc["role"]), "token_type": "bearer"}

@app.get("/auth/reset-password")
def reset_password(username: str):
    RESET_ATTEMPTS.append(time.time())
    if not VULN and len([t for t in RESET_ATTEMPTS if time.time() - t < 60]) > 3:
        raise HTTPException(429, "too many reset attempts")  # API6 hardened
    return {"message": "if user exists, reset email sent", "token_hint": f"reset-{username}" if VULN else None}

@app.get("/users/me")
def users_me(user: dict = Depends(current_user)):
    out = dict(USERS[user["uid"]]); out.pop("secret_note", None)
    return out

@app.get("/users/{user_id}/orders/{order_id}")
def user_order(user_id: int, order_id: int, user: dict = Depends(current_user)):
    order = ORDERS.get(order_id)
    if order is None:
        raise HTTPException(404, "not found")
    if not VULN and user["role"] != "admin" and order["owner_uid"] != user["uid"]:
        raise HTTPException(403, "not owner")  # BOLA hardened
    return order

@app.get("/users/{user_id}/orders")
def user_orders(user_id: int, user: dict = Depends(current_user)):
    if not VULN and user["role"] != "admin" and user_id != user["uid"]:
        raise HTTPException(403, "not owner")
    return [o for o in ORDERS.values() if o["owner_uid"] == user_id]

@app.patch("/orders/{order_id}")
def patch_order(order_id: int, body: OrderPatch, user: dict = Depends(current_user)):
    order = ORDERS.get(order_id)
    if order is None:
        raise HTTPException(404, "not found")
    if not VULN and user["role"] != "admin" and order["owner_uid"] != user["uid"]:
        raise HTTPException(403, "not owner")
    data = body.model_dump(exclude_unset=True)
    if VULN:
        order.update({k: v for k, v in data.items() if k != "status"})  # mass assignment (API3)
    if data.get("status") in ("paid", "cart", "shipped"):
        order["status"] = data["status"]
    return order

@app.get("/products")
def products(page: int = Query(0, ge=0), size: int = Query(10)):
    if not VULN and size > 50:
        raise HTTPException(422, "size above cap")  # API4 hardened
    return [{"id": i, "name": f"product-{i}"} for i in range(min(size, 10_000_000))][:size]

@app.get("/admin/users")
def admin_users(user: dict = Depends(current_user)):
    if not VULN:
        require_admin(user)  # BFLA hardened
    return list(USERS.values())

@app.post("/admin/reports/export")
def admin_export(user: dict = Depends(current_user)):
    if not VULN:
        require_admin(user)
    return {"report": "sensitive-export", "rows": 9999}

@app.get("/fetch/avatar")
def fetch_avatar(url: str):
    if _deny_external(url):
        raise HTTPException(400, "target blocked")  # SSRF hardened (safe) / lab-only guard
    import httpx
    try:
        r = httpx.get(url, timeout=2.0)
        return {"fetched": True, "status": r.status_code, "len": len(r.content)}
    except Exception as e:
        return {"fetched": False, "error": str(e)[:120]}

@app.get("/integrations/weather")
def weather(city: str = "lab-city"):
    import httpx
    try:
        r = httpx.get(f"{UPSTREAM}/weather?city={city}", timeout=2.0)
        payload = r.json()
    except Exception as e:
        return {"error": str(e)[:120]}
    if VULN:
        return payload  # trusts upstream blindly (API10)
    return {"city": payload.get("city"), "temp": payload.get("temp")}  # allowlist fields

@app.get("/api/v1/legacy/products")
def legacy_products():
    """Deprecated endpoint; intentionally NOT documented in the served OpenAPI spec."""
    if VULN:
        return {"legacy": True, "items": [1, 2, 3]}  # API9: undocumented & active
    raise HTTPException(404, "not found")            # hardened: removed

@app.delete("/admin/users/{user_id}")
def delete_user(user_id: int, user: dict = Depends(current_user)):
    if not VULN:
        require_admin(user)
    USERS.pop(user_id, None)
    return {"deleted": user_id}

# ---------------------------------------------------------------- served spec
# A hand-written spec that deliberately omits /api/v1/legacy/products (API9 setup)
OPENAPI = {
    "openapi": "3.0.3",
    "info": {"title": "SynthShop API", "version": "1.0.0"},
    "servers": [{"url": f"http://127.0.0.1:{PORT}"}],
    "paths": {
        "/auth/login": {"post": {"summary": "login", "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Login"}}}}, "responses": {"200": {"description": "token"}}}},
        "/auth/reset-password": {"get": {"summary": "reset", "parameters": [{"name": "username", "in": "query", "schema": {"type": "string"}}], "responses": {"200": {"description": "ok"}}}},
        "/users/me": {"get": {"summary": "me", "responses": {"200": {"description": "ok"}}, "security": [{"bearerAuth": []}]}},
        "/users/{user_id}/orders/{order_id}": {"get": {"summary": "order", "parameters": [
            {"name": "user_id", "in": "path", "schema": {"type": "integer"}},
            {"name": "order_id", "in": "path", "schema": {"type": "integer"}}],
            "responses": {"200": {"description": "ok"}}, "security": [{"bearerAuth": []}]}},
        "/users/{user_id}/orders": {"get": {"summary": "orders", "parameters": [
            {"name": "user_id", "in": "path", "schema": {"type": "integer"}}],
            "responses": {"200": {"description": "ok"}}, "security": [{"bearerAuth": []}]}},
        "/orders/{order_id}": {"patch": {"summary": "patch order", "parameters": [
            {"name": "order_id", "in": "path", "schema": {"type": "integer"}}],
            "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"status": {"type": "string"}}}}}},
            "responses": {"200": {"description": "ok"}}, "security": [{"bearerAuth": []}]}},
        "/products": {"get": {"summary": "products", "parameters": [
            {"name": "page", "in": "query", "schema": {"type": "integer", "default": 0}},
            {"name": "size", "in": "query", "schema": {"type": "integer", "default": 10}}],
            "responses": {"200": {"description": "ok"}}}},
        "/admin/users": {"get": {"summary": "admin users", "responses": {"200": {"description": "ok"}}, "security": [{"bearerAuth": []}]}},
        "/admin/reports/export": {"post": {"summary": "export", "responses": {"200": {"description": "ok"}}, "security": [{"bearerAuth": []}]}},
        "/fetch/avatar": {"get": {"summary": "avatar proxy", "parameters": [
            {"name": "url", "in": "query", "schema": {"type": "string", "format": "uri"}}],
            "responses": {"200": {"description": "ok"}}}},
        "/integrations/weather": {"get": {"summary": "weather", "parameters": [
            {"name": "city", "in": "query", "schema": {"type": "string"}}],
            "responses": {"200": {"description": "ok"}}}},
    },
    "components": {
        "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}},
        "schemas": {"Login": {"type": "object", "properties": {"username": {"type": "string"}, "password": {"type": "string"}}}},
    },
}

@app.get("/spec.json")
def spec():
    return OPENAPI

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=PORT, log_level="warning")
