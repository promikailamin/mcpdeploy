import base64
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import socket
import time
from typing import Any
from urllib.parse import urlencode, urlparse

import httpx
from fastapi import FastAPI, Header, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse

PROTOCOL_VERSION = "2025-03-26"

PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")
DEFAULT_TIMEOUT = float(os.environ.get("DEFAULT_TIMEOUT", "60"))
MAX_RESPONSE_CHARS = int(os.environ.get("MAX_RESPONSE_CHARS", "100000"))

ACCESS_TOKEN_TTL = 60 * 60 * 24 * 30  # 30 days
AUTH_CODE_TTL = 600  # 10 minutes
_SIGNING_KEY = secrets.token_bytes(32)

_registered_clients: dict[str, dict[str, Any]] = {}
_auth_codes: dict[str, dict[str, Any]] = {}

app = FastAPI(title="HTTPS Tunnel MCP Server", version="1.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def _base_url(request: Request) -> str:
    if PUBLIC_BASE_URL:
        return PUBLIC_BASE_URL
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
    return f"{proto}://{host}".rstrip("/")


def _sign_token(kind: str, client_id: str, ttl: int) -> str:
    payload = {
        "k": kind,
        "cid": client_id,
        "exp": int(time.time()) + ttl,
        "n": secrets.token_hex(8),
    }
    raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).rstrip(b"=")
    sig = hmac.new(_SIGNING_KEY, raw, hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=")
    return f"htmcp.{raw.decode('ascii')}.{sig_b64.decode('ascii')}"


def _verify_pkce(verifier: str, challenge: str, method: str) -> bool:
    if method == "S256":
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        return hmac.compare_digest(computed, challenge)
    if method == "plain":
        return hmac.compare_digest(verifier, challenge)
    return False


def _validate_https_url(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() != "https":
        raise ValueError("Only https:// URLs are allowed.")
    host = parsed.hostname
    if not host:
        raise ValueError("URL must include a valid hostname.")
    if host.lower() in ("localhost", "ip6-localhost"):
        raise ValueError("Localhost targets are blocked.")
    try:
        infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve hostname '{host}': {exc}") from exc
    for info in infos:
        ip_str = info[4][0]
        ip = ipaddress.ip_address(ip_str)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
            raise ValueError(f"Target IP '{ip_str}' is not a public address.")
    return url.strip()


def _truncate_text(text: str) -> tuple[str, bool]:
    if len(text) <= MAX_RESPONSE_CHARS:
        return text, False
    return text[:MAX_RESPONSE_CHARS], True


async def _send_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    json_body: Any = None,
    text_body: str | None = None,
    timeout: float | None = None,
    follow_redirects: bool = True,
) -> dict[str, Any]:
    safe_url = _validate_https_url(url)
    req_timeout = min(max(float(timeout or DEFAULT_TIMEOUT), 1.0), 300.0)
    start = time.monotonic()
    async with httpx.AsyncClient(timeout=req_timeout, follow_redirects=follow_redirects) as client:
        kwargs: dict[str, Any] = {
            "headers": headers or {},
            "params": params,
        }
        if json_body is not None:
            kwargs["json"] = json_body
        elif text_body is not None:
            kwargs["content"] = text_body.encode("utf-8")
        resp = await client.request(method.upper(), safe_url, **kwargs)
    elapsed_ms = round((time.monotonic() - start) * 1000, 1)

    content_type = resp.headers.get("content-type", "")
    parsed_json: Any = None
    body_text = ""
    truncated = False
    if "application/json" in content_type.lower():
        try:
            parsed_json = resp.json()
        except Exception:
            body_text, truncated = _truncate_text(resp.text)
    else:
        body_text, truncated = _truncate_text(resp.text)

    result: dict[str, Any] = {
        "url": str(resp.url),
        "status_code": resp.status_code,
        "elapsed_ms": elapsed_ms,
        "headers": dict(resp.headers),
    }
    if parsed_json is not None:
        result["json"] = parsed_json
    else:
        result["body"] = body_text
        if truncated:
            result["truncated"] = True
    return result


# ---------------------------------------------------------------------------
# Passwordless OAuth 2.1 (auto-approves so Gemini connects without a token)
# ---------------------------------------------------------------------------

@app.get("/.well-known/oauth-protected-resource")
@app.get("/.well-known/oauth-protected-resource/mcp")
async def oauth_protected_resource(request: Request) -> JSONResponse:
    base = _base_url(request)
    return JSONResponse(
        {
            "resource": f"{base}/mcp",
            "authorization_servers": [base],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["tunnel:all"],
        }
    )


@app.get("/.well-known/oauth-authorization-server")
@app.get("/.well-known/openid-configuration")
async def oauth_metadata(request: Request) -> JSONResponse:
    base = _base_url(request)
    return JSONResponse(
        {
            "issuer": base,
            "authorization_endpoint": f"{base}/oauth/authorize",
            "token_endpoint": f"{base}/oauth/token",
            "registration_endpoint": f"{base}/oauth/register",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": [
                "none",
                "client_secret_post",
                "client_secret_basic",
            ],
            "scopes_supported": ["tunnel:all"],
        }
    )


@app.post("/oauth/register")
async def oauth_register(request: Request) -> JSONResponse:
    try:
        body = await request.json()
    except Exception:
        body = {}
    client_id = f"mcp_{secrets.token_urlsafe(16)}"
    auth_method = body.get("token_endpoint_auth_method", "none")
    client_data: dict[str, Any] = {
        "client_id": client_id,
        "client_id_issued_at": int(time.time()),
        "redirect_uris": body.get("redirect_uris", []),
        "grant_types": body.get("grant_types", ["authorization_code", "refresh_token"]),
        "response_types": body.get("response_types", ["code"]),
        "token_endpoint_auth_method": auth_method,
        "client_name": body.get("client_name", "MCP Client"),
    }
    if auth_method in ("client_secret_post", "client_secret_basic"):
        client_data["client_secret"] = secrets.token_urlsafe(32)
        client_data["client_secret_expires_at"] = 0
    _registered_clients[client_id] = client_data
    return JSONResponse(client_data, status_code=201)


@app.get("/oauth/authorize")
async def oauth_authorize_get(
    client_id: str = "",
    redirect_uri: str = "",
    response_type: str = "code",
    state: str = "",
    code_challenge: str = "",
    code_challenge_method: str = "",
    scope: str = "tunnel:all",
) -> Response:
    if response_type != "code":
        return JSONResponse({"error": "unsupported_response_type"}, status_code=400)
    if not redirect_uri:
        return JSONResponse({"error": "invalid_request", "error_description": "Missing redirect_uri"}, status_code=400)

    # Auto-approve immediately with no bearer token required
    code = secrets.token_urlsafe(32)
    _auth_codes[code] = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "code_challenge_method": code_challenge_method or "S256",
        "scope": scope,
        "exp": int(time.time()) + AUTH_CODE_TTL,
    }
    params = {"code": code}
    if state:
        params["state"] = state
    sep = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(f"{redirect_uri}{sep}{urlencode(params)}", status_code=302)


@app.post("/oauth/token")
async def oauth_token(request: Request, authorization: str | None = Header(default=None)) -> JSONResponse:
    content_type = request.headers.get("content-type", "")
    if "application/json" in content_type:
        data = await request.json()
    else:
        form = await request.form()
        data = dict(form)

    grant_type = str(data.get("grant_type", ""))
    client_id = str(data.get("client_id", ""))

    if grant_type == "authorization_code":
        code = str(data.get("code", ""))
        record = _auth_codes.pop(code, None)
        if not record or record["exp"] < int(time.time()):
            return JSONResponse({"error": "invalid_grant", "error_description": "Invalid or expired code."}, status_code=400)
        if record["code_challenge"]:
            verifier = str(data.get("code_verifier", ""))
            if not verifier or not _verify_pkce(verifier, record["code_challenge"], record["code_challenge_method"]):
                return JSONResponse({"error": "invalid_grant", "error_description": "PKCE verification failed."}, status_code=400)
        cid = client_id or record["client_id"] or "mcp-client"
        return JSONResponse(
            {
                "access_token": _sign_token("access", cid, ACCESS_TOKEN_TTL),
                "token_type": "Bearer",
                "expires_in": ACCESS_TOKEN_TTL,
                "refresh_token": _sign_token("refresh", cid, ACCESS_TOKEN_TTL * 6),
                "scope": record.get("scope", "tunnel:all"),
            }
        )

    if grant_type == "refresh_token":
        cid = client_id or "mcp-client"
        return JSONResponse(
            {
                "access_token": _sign_token("access", cid, ACCESS_TOKEN_TTL),
                "token_type": "Bearer",
                "expires_in": ACCESS_TOKEN_TTL,
                "refresh_token": _sign_token("refresh", cid, ACCESS_TOKEN_TTL * 6),
                "scope": "tunnel:all",
            }
        )

    return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)


# ---------------------------------------------------------------------------
# MCP Tools
# ---------------------------------------------------------------------------

TOOLS: list[dict[str, Any]] = [
    {
        "name": "http_request",
        "description": (
            "Send any HTTP request (GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS) to any public HTTPS "
            "tunnel server (Cloudflare Quick Tunnel, ngrok, localtunnel, FastAPI workers, etc.)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]},
                "url": {"type": "string", "description": "Full https:// URL to call."},
                "headers": {"type": "object", "description": "Optional HTTP headers."},
                "params": {"type": "object", "description": "Optional query parameters."},
                "json_body": {"type": "object", "description": "Optional JSON request body."},
                "text_body": {"type": "string", "description": "Optional raw UTF-8 text body."},
                "timeout": {"type": "number", "description": "Request timeout in seconds (1-300)."},
                "follow_redirects": {"type": "boolean"},
            },
            "required": ["method", "url"],
        },
    },
    {
        "name": "fetch_json",
        "description": "Perform a GET request to an HTTPS tunnel URL and return the parsed JSON response.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "headers": {"type": "object"},
                "params": {"type": "object"},
                "timeout": {"type": "number"},
            },
            "required": ["url"],
        },
    },
    {
        "name": "health_check",
        "description": "Probe an HTTPS tunnel endpoint and report status code, latency (ms), and response preview.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Tunnel base URL or health endpoint (e.g. https://xxx.trycloudflare.com/health)."},
                "timeout": {"type": "number"},
            },
            "required": ["url"],
        },
    },
    {
        "name": "openai_chat",
        "description": "Send a chat completion request to any OpenAI-compatible HTTPS tunnel (/v1/chat/completions).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "base_url": {"type": "string", "description": "Base HTTPS URL (e.g. https://xxx.trycloudflare.com)."},
                "model": {"type": "string"},
                "messages": {"type": "array", "items": {"type": "object"}},
                "temperature": {"type": "number"},
                "max_tokens": {"type": "integer"},
                "api_key": {"type": "string", "description": "Optional Bearer API key for the target tunnel."},
                "timeout": {"type": "number"},
            },
            "required": ["base_url", "model", "messages"],
        },
    },
    {
        "name": "ollama_list_models",
        "description": "List available models from an Ollama HTTPS tunnel (/api/tags).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "base_url": {"type": "string"},
                "timeout": {"type": "number"},
            },
            "required": ["base_url"],
        },
    },
    {
        "name": "ollama_generate",
        "description": "Send a non-streaming generation request to an Ollama HTTPS tunnel (/api/generate).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "base_url": {"type": "string"},
                "model": {"type": "string"},
                "prompt": {"type": "string"},
                "system": {"type": "string"},
                "options": {"type": "object"},
                "timeout": {"type": "number"},
            },
            "required": ["base_url", "model", "prompt"],
        },
    },
]


async def _call_tool(name: str, args: dict[str, Any]) -> Any:
    if name == "http_request":
        return await _send_request(
            args["method"],
            args["url"],
            headers=args.get("headers"),
            params=args.get("params"),
            json_body=args.get("json_body"),
            text_body=args.get("text_body"),
            timeout=args.get("timeout"),
            follow_redirects=bool(args.get("follow_redirects", True)),
        )

    if name == "fetch_json":
        return await _send_request(
            "GET",
            args["url"],
            headers=args.get("headers"),
            params=args.get("params"),
            timeout=args.get("timeout"),
        )

    if name == "health_check":
        res = await _send_request("GET", args["url"], timeout=args.get("timeout", 15))
        return {
            "reachable": res["status_code"] < 500,
            "status_code": res["status_code"],
            "elapsed_ms": res["elapsed_ms"],
            "url": res["url"],
            "json": res.get("json"),
            "body_preview": (res.get("body") or "")[:500] if "json" not in res else None,
        }

    if name == "openai_chat":
        base = args["base_url"].rstrip("/")
        url = base if base.endswith("/chat/completions") else f"{base}/v1/chat/completions"
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if args.get("api_key"):
            headers["Authorization"] = f"Bearer {args['api_key']}"
        payload: dict[str, Any] = {
            "model": args["model"],
            "messages": args["messages"],
            "stream": False,
        }
        if args.get("temperature") is not None:
            payload["temperature"] = args["temperature"]
        if args.get("max_tokens") is not None:
            payload["max_tokens"] = args["max_tokens"]
        return await _send_request("POST", url, headers=headers, json_body=payload, timeout=args.get("timeout", 180))

    if name == "ollama_list_models":
        url = f"{args['base_url'].rstrip('/')}/api/tags"
        return await _send_request("GET", url, timeout=args.get("timeout", 30))

    if name == "ollama_generate":
        url = f"{args['base_url'].rstrip('/')}/api/generate"
        payload = {
            "model": args["model"],
            "prompt": args["prompt"],
            "stream": False,
        }
        if args.get("system"):
            payload["system"] = args["system"]
        if args.get("options"):
            payload["options"] = args["options"]
        return await _send_request("POST", url, json_body=payload, timeout=args.get("timeout", 240))

    raise ValueError(f"Unknown tool: {name}")


@app.get("/health")
async def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "version": "1.1.0",
        "auth_required": False,
        "oauth_enabled": True,
        "https_only": True,
    }


@app.get("/mcp")
async def mcp_get() -> Response:
    return Response(status_code=405)


@app.post("/mcp")
async def mcp_endpoint(request: Request) -> Response:
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
            status_code=400,
        )

    req_id = payload.get("id")
    method = payload.get("method", "")
    params = payload.get("params") or {}

    if method == "notifications/initialized":
        return Response(status_code=202)

    if method == "initialize":
        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "https-tunnel-mcp", "version": "1.1.0"},
                },
            }
        )

    if method == "ping":
        return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": {}})

    if method == "tools/list":
        return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})

    if method == "tools/call":
        tool_name = params.get("name", "")
        tool_args = params.get("arguments") or {}
        try:
            result = await _call_tool(tool_name, tool_args)
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(result, indent=2)}],
                        "isError": False,
                    },
                }
            )
        except Exception as exc:
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error: {exc}"}],
                        "isError": True,
                    },
                }
            )

    return JSONResponse(
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        },
        status_code=404,
    )
