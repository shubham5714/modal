"""
Modal EDL (External Dynamic List) Endpoint — compatible with Modal >= 1.0
Handles:
  GET    /edl      - Returns all IPs as plain text (one per line), EDL-compatible
  POST   /edl      - Insert one or more IPs / CIDRs into the list
  DELETE /edl      - Remove one or more IPs / CIDRs from the list
  DELETE /edl/all  - Flush the entire list

Install / deploy:
  pip install "modal>=1.0"
  modal deploy edl_endpoint.py
"""

import asyncio
import json
import os
import re
import secrets
from pathlib import Path
from typing import List, Optional

import modal
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.responses import PlainTextResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel

# ---------------------------------------------------------------------------
# Modal app
# ---------------------------------------------------------------------------
app = modal.App("edl-endpoint")

# Persistent storage via modal.Volume (replaces the deprecated modal.Dict).
# Data survives restarts and redeployments.
edl_volume = modal.Volume.from_name("edl-ip-volume", create_if_missing=True)
VOLUME_MOUNT = "/data"
EDL_FILE = f"{VOLUME_MOUNT}/edl.json"

# Container image
image = modal.Image.debian_slim().pip_install("fastapi[standard]", "pydantic")

# Credentials are stored as a Modal Secret (never hardcoded).
# Create once with:
#   modal secret create edl-auth EDL_USERNAME=youruser EDL_PASSWORD=yourpassword
edl_secret = modal.Secret.from_name("edl-auth")

# ---------------------------------------------------------------------------
# HTTP Basic Auth dependency
# ---------------------------------------------------------------------------
security = HTTPBasic()


def verify_credentials(credentials: HTTPBasicCredentials = Depends(security)):
    """Validate username + password against values stored in Modal Secret."""
    expected_username = os.environ.get("EDL_USERNAME", "")
    expected_password = os.environ.get("EDL_PASSWORD", "")

    # Use secrets.compare_digest to prevent timing attacks
    username_ok = secrets.compare_digest(
        credentials.username.encode(), expected_username.encode()
    )
    password_ok = secrets.compare_digest(
        credentials.password.encode(), expected_password.encode()
    )

    if not (username_ok and password_ok):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )

# ---------------------------------------------------------------------------
# Helpers: read / write the IP set through the mounted Volume
# ---------------------------------------------------------------------------
IP_PATTERN = re.compile(
    r"^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$"                         # IPv4 / CIDR
    r"|^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(/\d{1,3})?$"    # IPv6 / CIDR
)


def is_valid_ip(ip: str) -> bool:
    return bool(IP_PATTERN.match(ip.strip()))


async def load_ips() -> set:
    """Read IP list from volume file asynchronously."""
    p = Path(EDL_FILE)
    if not p.exists():
        return set()
    # run blocking file I/O in a thread to avoid blocking the event loop
    loop = asyncio.get_event_loop()
    text = await loop.run_in_executor(None, p.read_text)
    return set(json.loads(text))


async def save_ips(ip_set: set) -> None:
    """Write IP list to volume file and commit asynchronously."""
    loop = asyncio.get_event_loop()
    data = json.dumps(sorted(ip_set))
    await loop.run_in_executor(None, Path(EDL_FILE).write_text, data)
    # edl_volume.commit() is blocking — run it in executor too
    await loop.run_in_executor(None, edl_volume.commit)


# ---------------------------------------------------------------------------
# FastAPI application
# ---------------------------------------------------------------------------
web_app = FastAPI(title="EDL IP Endpoint")


# ── GET /edl ────────────────────────────────────────────────────────────────
@web_app.get("/edl", response_class=PlainTextResponse)
async def get_edl(_: None = Depends(verify_credentials)):
    """
    Returns all IPs as plain text, one per line.
    Fortigate / Palo Alto threat feed polls this URL with Basic Auth.
    """
    ips = sorted(await load_ips())
    return "\n".join(ips)


# ── POST /edl ───────────────────────────────────────────────────────────────
class IPPayload(BaseModel):
    ips: List[str]
    comment: Optional[str] = None  # metadata only, ignored in plain-text EDL output


@web_app.post("/edl", status_code=201)
async def insert_ips(payload: IPPayload, _: None = Depends(verify_credentials)):
    """
    Insert one or more IPs / CIDRs into the EDL list.
    Body: { "ips": ["1.2.3.4", "10.0.0.0/8"], "comment": "optional" }
    """
    invalid = [ip for ip in payload.ips if not is_valid_ip(ip)]
    if invalid:
        raise HTTPException(status_code=422, detail=f"Invalid IP(s) rejected: {invalid}")

    current = await load_ips()
    added, already_present = [], []

    for ip in payload.ips:
        ip = ip.strip()
        if ip in current:
            already_present.append(ip)
        else:
            current.add(ip)
            added.append(ip)

    await save_ips(current)
    return {
        "added": added,
        "already_present": already_present,
        "total_ips": len(current),
    }


# ── DELETE /edl ─────────────────────────────────────────────────────────────
@web_app.delete("/edl")
async def delete_ips(payload: IPPayload, _: None = Depends(verify_credentials)):
    """
    Remove one or more IPs / CIDRs from the EDL list.
    Body: { "ips": ["1.2.3.4"] }
    """
    current = await load_ips()
    removed, not_found = [], []

    for ip in payload.ips:
        ip = ip.strip()
        if ip in current:
            current.discard(ip)
            removed.append(ip)
        else:
            not_found.append(ip)

    await save_ips(current)
    return {
        "removed": removed,
        "not_found": not_found,
        "total_ips": len(current),
    }


# ── DELETE /edl/all ─────────────────────────────────────────────────────────
@web_app.delete("/edl/all")
async def flush_edl(_: None = Depends(verify_credentials)):
    """Clears ALL IPs from the EDL list. Use with caution."""
    await save_ips(set())
    return {"message": "EDL list cleared.", "total_ips": 0}


# ---------------------------------------------------------------------------
# Mount FastAPI inside Modal — 1.0+ syntax
# @modal.asgi_app() replaces the old @modal.web_endpoint pattern for full apps.
# ---------------------------------------------------------------------------
@app.function(
    image=image,
    volumes={VOLUME_MOUNT: edl_volume},
    secrets=[edl_secret],
)
@modal.asgi_app()
def edl_api():
    return web_app


# ---------------------------------------------------------------------------
# Local entrypoint — seed test data
# ---------------------------------------------------------------------------
@app.local_entrypoint()
def seed():
    """Run locally with:  modal run edl_endpoint.py"""
    test_ips = {"192.168.1.1", "10.0.0.0/8", "203.0.113.5"}
    # Write directly since volume isn't mounted locally
    import json
    print("Seed IPs (add via POST after deploying):", test_ips)
    print("Deploy with:  modal deploy edl_endpoint.py")
