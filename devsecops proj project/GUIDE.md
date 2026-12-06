# ParcelPoint: step-by-step DevSecOps walkthrough

A small parcel-tracking API with a security pipeline around it, deployed to AWS Lambda.
Every phase ends with a **✅ Verify** check. Do not move on until it passes.

**What you will have at the end**

```
Developer → GitHub → GitHub Actions
  ├─ TruffleHog    (secrets in the whole git history)
  ├─ pytest        (42 tests, coverage gate)
  ├─ Semgrep       (code security: public rules + your own rules)
  ├─ OSV-Scanner   (known vulnerabilities in locked dependencies)
  └─ Checkov       (Terraform, Dockerfile and the workflow itself)
        ↓ all green
Docker image → Syft (SBOM) → Grype (image vulnerabilities)
        ↓ main branch only, "production" environment
AWS ECR → AWS Lambda (public HTTPS URL) → live smoke test
        (Terraform, GitHub OIDC, KMS, DynamoDB, SSM)
```

Any HIGH or CRITICAL finding **fails the build** and stops the deploy.

**Skills you can put on your CV after this project**

| Skill | Where you practise it |
|---|---|
| Secure coding in Python (auth, validation, data minimisation) | Phase 1 |
| Supply-chain security (hash-locked dependencies, digest-pinned tools, SBOM) | Phases 1, 3, 4 |
| CI/CD security gates with GitHub Actions | Phase 3 |
| SAST, SCA, IaC scanning, container scanning | Phases 3 and 4 |
| Writing custom SAST rules | Phase 3 |
| Infrastructure as Code with Terraform on AWS | Phase 5 |
| Least-privilege IAM, KMS encryption, secrets management | Phase 5 |
| Keyless CI/CD auth (OIDC) and deployment approvals | Phase 5 |
| Risk acceptance (documented security exceptions) | Phases 3 and 5 |

---

## Contents

0. Setup (tools, accounts)
1. Build and test the app
2. Put it on GitHub
3. GitHub Actions security pipeline
4. Docker, SBOM and image scanning
5. Terraform + AWS Lambda deploy
6. Break it on purpose (demo gold)
7. Teardown (stop paying)
8. Day-by-day plan
9. Demo / presentation script
10. Troubleshooting

All finished files are already in the `parcelpoint/` folder of the project (and in `parcelpoint.zip`). You can copy them instead of typing. The guide shows every file in full so you understand what each line does.

---

## Phase 0: Setup (about 1 hour)

### Install these tools

| Tool | Check it works |
|---|---|
| Git | `git --version` |
| Python **3.12** | `python3 --version` |
| Docker Desktop | `docker run hello-world` |
| Terraform 1.6+ | `terraform version` |
| AWS CLI v2 | `aws --version` |

Use Python 3.12 if you can: the dependency lockfile is generated for it, and so is the container.
On Windows, use **Git Bash** or **WSL** so the commands below work as written. On Windows, type `python` where this guide says `python3`.

You do **not** need to install TruffleHog, Semgrep, OSV-Scanner, Checkov, Syft or Grype. This guide runs each of them through Docker, exactly the same version the pipeline uses.

### Accounts

1. **GitHub** account (free). The repo must be **public** so that environment approvals (Phase 5) are free.
2. **AWS** account. Then, before anything else:
   - Turn on MFA for the root user.
   - Create a **budget alert**: Billing → Budgets → Create budget → "Zero spend" or $5 template. You get an email if anything costs money.
3. **Log in to AWS from your laptop** (for Terraform only):
   - Best: IAM Identity Center user, then `aws configure sso`.
   - Quick option: an IAM user with an access key, `aws configure`. Delete the key after the capstone. Never put it in GitHub.

✅ **Verify**

```bash
aws sts get-caller-identity
```

You should see your account number. If you see an error, fix your login before Phase 5.

---

## Phase 1: Build and test the app (Day 1)

### 1.1 Create the folders

```bash
mkdir parcelpoint && cd parcelpoint
mkdir -p app/src app/tests
touch app/src/__init__.py app/tests/__init__.py
```

### 1.2 Dependencies: a hash-locked lockfile

Most projects pin only the packages they import. The packages *those* packages pull in are left floating, so the build can change without anyone touching the code. That is how many supply-chain attacks get in.

Here you write your direct dependencies in `requirements.in`, and a tool (`pip-compile`) generates `requirements.txt` with **every** package pinned and a **SHA-256 hash** for each file. `pip install --require-hashes` then refuses any file whose hash does not match, even if someone replaces it on PyPI.

`app/requirements.in` (you edit this one)

```text
# Direct dependencies only. requirements.txt is generated from this file with
# pip-compile --generate-hashes. Never edit requirements.txt by hand.
fastapi==0.165.1
uvicorn==0.55.0
boto3==1.44.18
# Held back on purpose: opentelemetry-api 1.46.0 changed get_logger() and
# breaks FastAPI 0.165.1 request handling. Remove this line once FastAPI fixes it.
opentelemetry-api==1.45.3
```

> The `opentelemetry-api` line is a real lesson: version 1.46.0 broke FastAPI's request handling the week this guide was written. A lockfile means that kind of upstream change can never surprise you in production. Your tests caught it before it shipped.

`app/requirements-dev.txt` (tools for tests, never shipped in the image)

```text
# Test and tooling packages. Not shipped in the container image.
# Install the app's locked dependencies first:
#   pip install --require-hashes -r requirements.txt
pytest==9.2.0
pytest-cov==7.1.0
httpx2==2.18.0
pip-tools==7.7.0
```

Generate the lockfile:

```bash
cd app
python3 -m venv .venv
source .venv/bin/activate     # Windows Git Bash: source .venv/Scripts/activate
pip install pip-tools==7.7.0
pip-compile --generate-hashes --strip-extras --allow-unsafe -o requirements.txt requirements.in
```

Open `requirements.txt`. You will see about 20 packages, each with one or more `--hash=sha256:...` lines. **Never edit this file by hand.** To change a version: edit `requirements.in`, run the same `pip-compile` command, commit both files. The pipeline checks that they match.

### 1.3 The data store

On AWS the shipments live in DynamoDB. On your laptop and in tests they live in memory. Both classes have the same three methods, so the app does not care which one it gets. Note the **conditional writes**: if two people update the same parcel at the same moment, the second one gets a conflict instead of silently overwriting the first.

`app/src/store.py`

```python
"""Where shipments are kept.

MemoryStore is used for tests and local runs. DynamoStore is used on AWS.
Both have the same three methods, so the app does not care which it gets.
Records only hold strings and integers (weight is stored in grams), because
DynamoDB does not accept Python floats.
"""
import copy


class ConflictError(Exception):
    """Someone else changed the shipment first, or the code already exists."""


class MemoryStore:
    def __init__(self):
        self._items = {}

    def create(self, item):
        code = item["tracking_code"]
        if code in self._items:
            raise ConflictError(code)
        self._items[code] = copy.deepcopy(item)

    def get(self, code):
        item = self._items.get(code)
        return copy.deepcopy(item) if item is not None else None

    def update(self, item, expected_status):
        current = self._items.get(item["tracking_code"])
        if current is None or current["status"] != expected_status:
            raise ConflictError(item["tracking_code"])
        self._items[item["tracking_code"]] = copy.deepcopy(item)


class DynamoStore:
    """Thin wrapper around a boto3 DynamoDB Table.

    Conditional writes stop two requests from overwriting each other
    (optimistic locking on the status field).
    """

    def __init__(self, table):
        self._table = table

    def create(self, item):
        try:
            self._table.put_item(
                Item=item, ConditionExpression="attribute_not_exists(tracking_code)"
            )
        except self._table.meta.client.exceptions.ConditionalCheckFailedException as exc:
            raise ConflictError(item["tracking_code"]) from exc

    def get(self, code):
        resp = self._table.get_item(Key={"tracking_code": code}, ConsistentRead=True)
        return resp.get("Item")

    def update(self, item, expected_status):
        try:
            self._table.put_item(
                Item=item,
                ConditionExpression="#s = :expected",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={":expected": expected_status},
            )
        except self._table.meta.client.exceptions.ConditionalCheckFailedException as exc:
            raise ConflictError(item["tracking_code"]) from exc
```

### 1.4 The app

Read the docstring at the top first: it lists every security control. Then find each one in the code.

`app/src/app.py`

```python
"""ParcelPoint: a small parcel-tracking API used to demonstrate a DevSecOps pipeline.

Staff (with the API key) create shipments and add tracking events.
Anyone with a tracking code can see where their parcel is.

Security built in:
  * API key auth with a constant-time compare; the key is read from
    AWS SSM Parameter Store at start-up, never from code or the image
  * Strict input validation (unknown fields rejected, safe characters only)
  * Validation errors never echo the user's input back
  * A request size limit
  * The public tracking page hides personal data (recipient name, weight)
  * Tracking codes are random and unguessable, and an unknown code and a
    malformed code get the same 404, so codes cannot be enumerated
  * A status state machine: a delivered parcel cannot go back in transit
  * Security headers on every response, no stack traces to clients
  * Interactive API docs are off unless ENABLE_DOCS=true
"""
import hmac
import logging
import os
import re
import secrets
from datetime import datetime, timezone
from typing import Literal, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from .store import ConflictError, DynamoStore, MemoryStore

MAX_BODY_BYTES = 8 * 1024
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I/L: easy to read out
CODE_RE = re.compile(r"^PP-[%s]{10}$" % CODE_ALPHABET)
SAFE_TEXT = r"^[\w .,'\-]+$"  # letters (any language), digits, space and . , ' -

# Which status can follow which. Anything else is rejected with 409.
TRANSITIONS = {
    "CREATED": {"PICKED_UP", "CANCELLED"},
    "PICKED_UP": {"IN_TRANSIT", "EXCEPTION"},
    "IN_TRANSIT": {"IN_TRANSIT", "OUT_FOR_DELIVERY", "EXCEPTION"},
    "OUT_FOR_DELIVERY": {"DELIVERED", "EXCEPTION"},
    "EXCEPTION": {"IN_TRANSIT", "OUT_FOR_DELIVERY", "CANCELLED"},
    "DELIVERED": set(),
    "CANCELLED": set(),
}
EventStatus = Literal[
    "PICKED_UP", "IN_TRANSIT", "OUT_FOR_DELIVERY", "DELIVERED", "EXCEPTION", "CANCELLED"
]

log = logging.getLogger("parcelpoint")
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))


class ShipmentIn(BaseModel):
    model_config = ConfigDict(extra="forbid")  # unknown fields are an error
    recipient_name: str = Field(min_length=1, max_length=80, pattern=SAFE_TEXT)
    destination_city: str = Field(min_length=1, max_length=60, pattern=SAFE_TEXT)
    weight_kg: float = Field(gt=0, le=70)


class EventIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: EventStatus
    location: str = Field(min_length=1, max_length=60, pattern=SAFE_TEXT)


def load_api_key(env=os.environ, ssm_client_factory=None):
    """API_KEY wins (local runs and tests). On AWS, API_KEY_PARAM names an
    encrypted SSM parameter that is read once at start-up."""
    if env.get("API_KEY"):
        return env["API_KEY"]
    param = env.get("API_KEY_PARAM")
    if not param:
        return ""
    if ssm_client_factory is None:  # pragma: no cover - real AWS only
        import boto3

        ssm_client_factory = lambda: boto3.client("ssm")  # noqa: E731
    resp = ssm_client_factory().get_parameter(Name=param, WithDecryption=True)
    return resp["Parameter"]["Value"]


def build_store(env=os.environ, table_factory=None):
    """DynamoDB when TABLE_NAME is set (on AWS), memory otherwise."""
    name = env.get("TABLE_NAME")
    if not name:
        return MemoryStore()
    if table_factory is None:  # pragma: no cover - real AWS only
        import boto3

        table_factory = lambda n: boto3.resource("dynamodb").Table(n)  # noqa: E731
    return DynamoStore(table_factory(name))


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _new_code():
    return "PP-" + "".join(secrets.choice(CODE_ALPHABET) for _ in range(10))


def _public_view(item):
    """What anyone with the code may see. No name, no weight."""
    return {
        "tracking_code": item["tracking_code"],
        "status": item["status"],
        "destination_city": item["destination_city"],
        "events": item["events"],
    }


def _staff_view(item):
    view = _public_view(item)
    view["recipient_name"] = item["recipient_name"]
    view["weight_kg"] = int(item["weight_grams"]) / 1000
    view["created_at"] = item["created_at"]
    return view


def create_app(api_key=None, store=None):
    docs = os.getenv("ENABLE_DOCS", "false").lower() == "true"
    app = FastAPI(
        title="ParcelPoint",
        docs_url="/docs" if docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs else None,
    )
    key = api_key if api_key is not None else load_api_key()
    db = store if store is not None else build_store()
    if not key:
        log.warning("no API key configured, so all staff requests will be rejected")

    def require_api_key(x_api_key: Optional[str] = Header(default=None)):
        supplied = (x_api_key or "").encode()
        if not key or not hmac.compare_digest(supplied, key.encode()):
            log.warning("authentication failed")
            raise HTTPException(status_code=401, detail="unauthorized")

    def lookup(code):
        item = db.get(code) if CODE_RE.fullmatch(code) else None
        if item is None:  # same answer for malformed and unknown codes
            raise HTTPException(status_code=404, detail="not found")
        return item

    # ---------- middleware ----------
    @app.middleware("http")
    async def limit_and_harden(request: Request, call_next):
        if request.method in ("POST", "PUT", "PATCH"):
            length = request.headers.get("content-length")
            if length is None:
                return JSONResponse({"error": "length required"}, status_code=411)
            if not length.isdigit() or int(length) > MAX_BODY_BYTES:
                return JSONResponse({"error": "payload too large"}, status_code=413)
        resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    # ---------- error handlers: short messages, no internals ----------
    @app.exception_handler(StarletteHTTPException)
    async def http_error(_request, exc):
        messages = {404: "not found", 405: "method not allowed"}
        detail = exc.detail if exc.status_code not in messages else messages[exc.status_code]
        return JSONResponse({"error": detail}, status_code=exc.status_code)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request, exc):
        # Name the bad fields, but never echo what the user sent.
        fields = sorted({".".join(str(p) for p in e["loc"][1:]) or "body" for e in exc.errors()})
        return JSONResponse({"error": "invalid request", "fields": fields}, status_code=422)

    @app.exception_handler(Exception)
    async def unhandled(_request, _exc):
        log.exception("unhandled error")
        return JSONResponse({"error": "internal error"}, status_code=500)

    # ---------- public routes ----------
    @app.get("/")
    def index():
        return {"service": "parcelpoint", "version": os.getenv("APP_VERSION", "dev")}

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/api/v1/track/{code}")
    def track(code: str):
        return _public_view(lookup(code))

    # ---------- staff routes (API key required) ----------
    @app.post("/api/v1/shipments", status_code=201, dependencies=[Depends(require_api_key)])
    def create_shipment(body: ShipmentIn):
        item = {
            "tracking_code": _new_code(),
            "status": "CREATED",
            "recipient_name": body.recipient_name,
            "destination_city": body.destination_city,
            "weight_grams": round(body.weight_kg * 1000),
            "created_at": _now(),
            "events": [{"status": "CREATED", "location": body.destination_city, "at": _now()}],
        }
        db.create(item)
        log.info("shipment created %s", item["tracking_code"])  # code only, no personal data
        return _staff_view(item)

    @app.get("/api/v1/shipments/{code}", dependencies=[Depends(require_api_key)])
    def get_shipment(code: str):
        return _staff_view(lookup(code))

    @app.post("/api/v1/shipments/{code}/events", dependencies=[Depends(require_api_key)])
    def add_event(code: str, body: EventIn):
        item = lookup(code)
        previous = item["status"]
        if body.status not in TRANSITIONS[previous]:
            raise HTTPException(status_code=409, detail=f"cannot go from {previous} to {body.status}")
        item["status"] = body.status
        item["events"].append({"status": body.status, "location": body.location, "at": _now()})
        try:
            db.update(item, expected_status=previous)
        except ConflictError:
            raise HTTPException(status_code=409, detail="shipment changed, try again") from None
        return _staff_view(item)

    return app


app = create_app()
```

**Things to be able to explain in your demo:**

- **Why does the public tracking page leave out the name and weight?** Data minimisation (a GDPR / NDPR principle). Anyone who has a tracking code can see it, so it shows only what a customer needs.
- **Why are malformed and unknown codes both a plain 404?** If they returned different errors, an attacker could learn the code format and start guessing. Codes are 10 characters from a 31-letter alphabet: about 800 trillion combinations.
- **Why is auth checked before validation?** Without the key, you get `401` and nothing else. You learn nothing about which fields exist.
- **Why does the validation error not repeat the input?** Echoing input back is how reflected XSS and log injection start.
- **Why a state machine?** Business-logic abuse is a real attack class (OWASP API Security Top 10, API6). A delivered parcel must not be "un-delivered".

### 1.5 The tests

42 tests. Most of them test a **security control**, not a feature. A security control without a test will be removed by accident one day.

`app/tests/test_app.py`

```python
import copy

import pytest
from fastapi.testclient import TestClient

from src.app import CODE_RE, build_store, create_app, load_api_key
from src.store import ConflictError, DynamoStore, MemoryStore

KEY = "test-key-123"  # fake value used only in tests
STAFF = {"X-API-Key": KEY}
GOOD = {"recipient_name": "Adaeze Okafor", "destination_city": "Lagos", "weight_kg": 2.5}


@pytest.fixture()
def client():
    return TestClient(create_app(api_key=KEY, store=MemoryStore()))


def new_shipment(client):
    r = client.post("/api/v1/shipments", json=GOOD, headers=STAFF)
    assert r.status_code == 201
    return r.json()["tracking_code"]


def move(client, code, status, location="Ikeja hub"):
    return client.post(f"/api/v1/shipments/{code}/events",
                       json={"status": status, "location": location}, headers=STAFF)


# ---------- basics ----------
def test_index_and_health(client):
    assert client.get("/").json()["service"] == "parcelpoint"
    assert client.get("/healthz").json() == {"status": "ok"}


def test_security_headers_present(client):
    r = client.get("/healthz")
    for h in ("X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy",
              "Strict-Transport-Security", "Cache-Control"):
        assert h in r.headers


def test_api_docs_are_off_by_default(client):
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_unknown_route_and_method(client):
    assert client.get("/nope").json() == {"error": "not found"}
    assert client.delete("/api/v1/shipments").status_code == 405


# ---------- authentication ----------
@pytest.mark.parametrize("headers", [{}, {"X-API-Key": "wrong"}, {"X-API-Key": ""}])
def test_staff_routes_need_the_key(client, headers):
    assert client.post("/api/v1/shipments", json=GOOD, headers=headers).status_code == 401
    assert client.get("/api/v1/shipments/PP-ABCDEFGHJK", headers=headers).status_code == 401


def test_auth_is_checked_before_validation(client):
    # An attacker without the key learns nothing about the expected fields.
    r = client.post("/api/v1/shipments", json={"junk": 1})
    assert r.status_code == 401


def test_no_key_configured_rejects_everything():
    c = TestClient(create_app(api_key="", store=MemoryStore()))
    assert c.post("/api/v1/shipments", json=GOOD, headers={"X-API-Key": ""}).status_code == 401


# ---------- the main flow ----------
def test_full_delivery_journey(client):
    code = new_shipment(client)
    assert CODE_RE.fullmatch(code)
    for status in ("PICKED_UP", "IN_TRANSIT", "IN_TRANSIT", "OUT_FOR_DELIVERY", "DELIVERED"):
        r = move(client, code, status)
        assert r.status_code == 200, r.json()
    public = client.get(f"/api/v1/track/{code}").json()
    assert public["status"] == "DELIVERED"
    assert len(public["events"]) == 6  # CREATED + 5 moves


def test_public_tracking_hides_personal_data(client):
    code = new_shipment(client)
    public = client.get(f"/api/v1/track/{code}").json()
    assert "recipient_name" not in public and "weight_kg" not in public
    staff = client.get(f"/api/v1/shipments/{code}", headers=STAFF).json()
    assert staff["recipient_name"] == "Adaeze Okafor" and staff["weight_kg"] == 2.5


def test_tracking_codes_are_unique_and_random(client):
    codes = {new_shipment(client) for _ in range(50)}
    assert len(codes) == 50


@pytest.mark.parametrize("code", ["PP-0000000000", "PP-ABCDEFGHJK", "../etc/passwd",
                                  "pp-abcdefghjk", "PP-ABC' OR 1=1--", "x" * 300])
def test_unknown_and_malformed_codes_look_the_same(client, code):
    r = client.get(f"/api/v1/track/{code}")
    assert r.status_code == 404 and r.json() == {"error": "not found"}


# ---------- business rules ----------
def test_cannot_skip_steps(client):
    code = new_shipment(client)
    r = move(client, code, "DELIVERED")
    assert r.status_code == 409 and "CREATED" in r.json()["error"]


def test_delivered_is_final(client):
    code = new_shipment(client)
    for status in ("PICKED_UP", "IN_TRANSIT", "OUT_FOR_DELIVERY", "DELIVERED"):
        move(client, code, status)
    assert move(client, code, "IN_TRANSIT").status_code == 409


def test_event_on_unknown_shipment(client):
    assert move(client, "PP-ABCDEFGHJK", "PICKED_UP").status_code == 404


# ---------- input validation ----------
@pytest.mark.parametrize("bad", [
    {**GOOD, "recipient_name": "<script>alert(1)</script>"},
    {**GOOD, "recipient_name": ""},
    {**GOOD, "recipient_name": "a" * 81},
    {**GOOD, "destination_city": "Lagos; DROP TABLE"},
    {**GOOD, "weight_kg": 0},
    {**GOOD, "weight_kg": 500},
    {**GOOD, "weight_kg": "heavy"},
    {**GOOD, "is_admin": True},  # unknown fields are rejected
    {"recipient_name": "Only name"},
])
def test_rejects_bad_shipments(client, bad):
    r = client.post("/api/v1/shipments", json=bad, headers=STAFF)
    assert r.status_code == 422
    assert "<script>" not in r.text and "DROP" not in r.text  # input is never echoed


def test_accepts_names_in_other_languages(client):
    body = {**GOOD, "recipient_name": "Adébáyọ̀ O'Neil-Ọlá"}
    assert client.post("/api/v1/shipments", json=body, headers=STAFF).status_code == 201


def test_rejects_unknown_status(client):
    code = new_shipment(client)
    assert move(client, code, "TELEPORTED").status_code == 422


def test_rejects_non_object_json(client):
    r = client.post("/api/v1/shipments", content=b"[]",
                    headers={**STAFF, "Content-Type": "application/json"})
    assert r.status_code == 422


def test_payload_size_limit(client):
    r = client.post("/api/v1/shipments", content=b"x" * 20000,
                    headers={**STAFF, "Content-Type": "application/json"})
    assert r.status_code == 413


def test_chunked_body_without_length_is_refused(client):
    def chunks():
        yield b"{}"
    r = client.post("/api/v1/shipments", content=chunks(), headers=STAFF)
    assert r.status_code == 411


# ---------- errors never leak internals ----------
def test_internal_errors_are_generic():
    class Broken(MemoryStore):
        def get(self, code):
            raise RuntimeError("database password is hunter2")

    c = TestClient(create_app(api_key=KEY, store=Broken()), raise_server_exceptions=False)
    r = c.get("/api/v1/track/PP-ABCDEFGHJK")
    assert r.status_code == 500 and r.json() == {"error": "internal error"}
    assert "hunter2" not in r.text


def test_concurrent_update_is_detected():
    class Racy(MemoryStore):
        def update(self, item, expected_status):
            raise ConflictError(item["tracking_code"])

    c = TestClient(create_app(api_key=KEY, store=Racy()))
    code = new_shipment(c)
    assert move(c, code, "PICKED_UP").status_code == 409


# ---------- configuration helpers (no real AWS needed) ----------
class FakeSSM:
    def get_parameter(self, Name, WithDecryption):
        assert WithDecryption is True
        return {"Parameter": {"Value": f"secret-from-{Name}"}}


def test_api_key_sources():
    assert load_api_key({"API_KEY": "abc"}) == "abc"
    assert load_api_key({"API_KEY_PARAM": "/pp/key"}, lambda: FakeSSM()) == "secret-from-/pp/key"
    assert load_api_key({}) == ""


class FakeTable:
    """Just enough of a boto3 DynamoDB Table to test DynamoStore."""

    class _Exceptions:
        class ConditionalCheckFailedException(Exception):
            pass

    class meta:  # noqa: N801 - mirrors boto3's attribute name
        class client:  # noqa: N801
            pass

    meta.client.exceptions = _Exceptions

    def __init__(self):
        self.items = {}

    def put_item(self, Item, ConditionExpression, **kw):
        code = Item["tracking_code"]
        if ConditionExpression.startswith("attribute_not_exists"):
            ok = code not in self.items
        else:
            ok = code in self.items and \
                self.items[code]["status"] == kw["ExpressionAttributeValues"][":expected"]
        if not ok:
            raise self._Exceptions.ConditionalCheckFailedException()
        self.items[code] = copy.deepcopy(Item)

    def get_item(self, Key, ConsistentRead):
        item = self.items.get(Key["tracking_code"])
        return {"Item": copy.deepcopy(item)} if item else {}  # like boto3: a fresh copy


def test_dynamo_store_with_the_app():
    table = FakeTable()
    store = build_store({"TABLE_NAME": "parcelpoint"}, table_factory=lambda name: table)
    assert isinstance(store, DynamoStore)
    c = TestClient(create_app(api_key=KEY, store=store))
    code = new_shipment(c)
    assert move(c, code, "PICKED_UP").status_code == 200
    assert table.items[code]["status"] == "PICKED_UP"


def test_dynamo_store_conditions():
    store = DynamoStore(FakeTable())
    item = {"tracking_code": "PP-ABCDEFGHJK", "status": "CREATED"}
    store.create(item)
    with pytest.raises(ConflictError):
        store.create(item)  # same code twice
    with pytest.raises(ConflictError):
        store.update({**item, "status": "PICKED_UP"}, expected_status="IN_TRANSIT")
    assert store.get("PP-NOPE") is None


def test_build_store_defaults_to_memory():
    assert isinstance(build_store({}), MemoryStore)


def test_memory_store_conditions():
    s = MemoryStore()
    s.create({"tracking_code": "A", "status": "CREATED"})
    with pytest.raises(ConflictError):
        s.create({"tracking_code": "A", "status": "CREATED"})
    with pytest.raises(ConflictError):
        s.update({"tracking_code": "B", "status": "X"}, expected_status="CREATED")
```

### 1.6 Run it

Still in `app/` with the virtualenv active:

```bash
pip install --require-hashes -r requirements.txt
pip install -r requirements-dev.txt
pytest -q --cov=src --cov-fail-under=85
```

Try the app by hand. `ENABLE_DOCS=true` turns on the interactive docs for local use only:

```bash
API_KEY=dev-only-key ENABLE_DOCS=true uvicorn src.app:app --port 8080
```

In a second terminal:

```bash
curl http://127.0.0.1:8080/healthz

# staff: create a shipment (copy the tracking_code from the answer)
curl -X POST http://127.0.0.1:8080/api/v1/shipments \
  -H "X-API-Key: dev-only-key" -H "Content-Type: application/json" \
  -d '{"recipient_name":"Adaeze Okafor","destination_city":"Lagos","weight_kg":2.5}'

# staff: move it along
curl -X POST http://127.0.0.1:8080/api/v1/shipments/PP-XXXXXXXXXX/events \
  -H "X-API-Key: dev-only-key" -H "Content-Type: application/json" \
  -d '{"status":"PICKED_UP","location":"Ikeja hub"}'

# customer: track it (no key, no name in the answer)
curl http://127.0.0.1:8080/api/v1/track/PP-XXXXXXXXXX
```

Open http://127.0.0.1:8080/docs in a browser to see the API docs. Stop the app with Ctrl+C, then restart it **without** `ENABLE_DOCS=true`: `/docs` now returns 404. Go back up: `cd ..`

✅ **Verify**

- pytest: `42 passed`, coverage 100% (the gate is 85%).
- Creating a shipment without the key returns `401`.
- Trying `"status":"DELIVERED"` straight after `CREATED` returns `409`.
- The track answer has no `recipient_name`.

---

## Phase 2: Put it on GitHub (Day 1)

### 2.1 Housekeeping files

`.gitignore` (keeps secrets, build outputs and Terraform state out of git)

```text
__pycache__/
*.pyc
.venv/
.pytest_cache/
.coverage
# Build outputs from the pipeline
sbom.*.json
image.tar.gz
# Terraform: state can contain secrets, never commit it
infra/.terraform/
infra/*.tfstate
infra/*.tfstate.*
infra/*.tfvars
```

`.github/dependabot.yml` (GitHub opens a pull request each week when something you pinned has an update; the pipeline then tests and scans that update before you merge it)

```yaml
# Dependabot opens a pull request when a pinned version has an update.
# Every update then goes through the full security pipeline before merge.
version: 2
updates:
  - package-ecosystem: pip
    directory: /app
    schedule: { interval: weekly }
  - package-ecosystem: docker
    directory: /app
    schedule: { interval: weekly }
  - package-ecosystem: github-actions
    directory: /
    schedule: { interval: weekly }
  - package-ecosystem: terraform
    directory: /infra
    schedule: { interval: weekly }
```

`README.md`: copy it from the project folder, or write your own short one.

### 2.2 Create the repo and push

1. On github.com: **New repository** → name `parcelpoint` → **Public** → no README → Create.
2. Then:

```bash
git init -b main
git add .
git commit -m "ParcelPoint app with tests"
git remote add origin https://github.com/YOUR_USERNAME/parcelpoint.git
git push -u origin main
```

### 2.3 Turn on free GitHub security features

Repo → **Settings → Advanced Security** (called "Code security" on some accounts):
- Dependabot alerts: **On**
- Dependabot security updates: **On**
- Secret protection / push protection: **On** (blocks a push that contains a real secret)

✅ **Verify**

- Your code shows on GitHub, with no `.venv` folder.
- `git status` says "nothing to commit".
- Repo → **Insights → Dependency graph → Dependabot** lists 4 ecosystems.

---

## Phase 3: GitHub Actions security pipeline (Day 2)

This is the heart of the project. One workflow file, 6 jobs. The first 4 run in parallel. The image job starts only if all 4 pass, and the deploy job only after the image job.

| Job | Tool | Type of check | Fails when |
|---|---|---|---|
| 1 | TruffleHog | secrets | any secret in any commit, verified or not |
| 2 | pytest | tests | a test fails or coverage < 85% |
| 2 | pip-compile | supply chain | `requirements.txt` does not match `requirements.in` |
| 2 | Semgrep | SAST | any finding from `p/python` or your own rules |
| 3 | OSV-Scanner | SCA | any known vulnerability in a locked dependency |
| 4 | terraform + Checkov | IaC | invalid Terraform or any failed Checkov check |
| 5 | Syft + Grype | container | fixable HIGH/CRITICAL in the image |
| 6 | AWS CLI + curl | deploy + smoke test | live app is not the new version, headers missing, or staff route open |

> Job 4 needs the `infra/` folder from Phase 5. Add the whole file now. Job 4 fails until `infra/` exists (so job 5 does not run yet), and job 6 skips itself until you set the AWS variables in Phase 5.

### 3.1 Your own Semgrep rules

Public rulesets catch common bugs. Real AppSec teams also write rules for **their own** mistakes, so a bug fixed once never comes back. These 5 rules are short enough to read in a minute.

`.semgrep/parcelpoint-rules.yml`

```yaml
# Project-specific Semgrep rules. They run together with the public
# p/python ruleset in CI. Each rule encodes a mistake we never want back.
rules:
  - id: secret-compared-with-equals
    languages: [python]
    severity: ERROR
    message: >-
      Comparing a secret with == leaks timing information.
      Use hmac.compare_digest() instead.
    patterns:
      - pattern-either:
          - pattern: $A == $B
          - pattern: $A != $B
      - metavariable-regex:
          metavariable: $B
          regex: (?i)(api_?key|token|secret|password|\bkey\b)

  - id: personal-data-in-logs
    languages: [python]
    severity: ERROR
    message: >-
      Do not write personal data (recipient name) to logs. Log the tracking code instead.
    pattern-either:
      - pattern: $LOG.$METHOD(..., <... $X["recipient_name"] ...>, ...)
      - pattern: $LOG.$METHOD(..., <... $X.recipient_name ...>, ...)

  - id: exception-detail-returned-to-client
    languages: [python]
    severity: ERROR
    message: >-
      Returning exception text to the client can leak internals.
      Log it and return a generic message.
    patterns:
      - pattern-inside: |
          try:
            ...
          except $E as $ERR:
            ...
      - pattern-either:
          - pattern: JSONResponse(<... $ERR ...>, ...)
          - pattern: 'HTTPException(..., detail=<... $ERR ...>, ...)'

  - id: shell-true
    languages: [python]
    severity: ERROR
    message: subprocess with shell=True allows command injection. Pass a list and shell=False.
    pattern: subprocess.$FUNC(..., shell=True, ...)

  - id: dangerous-eval
    languages: [python]
    severity: ERROR
    message: eval()/exec() run arbitrary code.
    pattern-either:
      - pattern: eval(...)
      - pattern: exec(...)
```

### 3.2 Exception files (empty for now)

When a scanner reports something you cannot fix yet, you do **not** turn the scanner off. You add a narrow, dated exception with a reason, and it gets reviewed in a pull request like any code. These files start empty so the process is ready.

`osv-scanner.toml`

```toml
# OSV-Scanner exceptions. Keep this list short. Each entry needs a reason,
# an owner and an expiry date, and is reviewed in a pull request like code.
#
# Example (do not uncomment unless you really accept the risk):
# [[IgnoredVulns]]
# id = "GHSA-xxxx-xxxx-xxxx"
# ignoreUntil = 2027-01-31
# reason = "Only affects the HTTP/2 server; we run behind Lambda. Owner: <name>"
```

`.grype.yaml`

```yaml
# Grype settings and accepted risks for the container image.
# Every ignore entry needs a reason, an owner and a review date in a comment.
ignore: []
# Example:
# ignore:
#   - vulnerability: CVE-2026-00000
#     package:
#       name: libexample
#     # Reason: not reachable, no fix released. Owner: <name>. Review: 2027-01-31
```

### 3.3 The workflow

**Security choices in this file (say these in your demo):**
- `permissions: contents: read`: the workflow token can only read the repo by default. Only the deploy job may request an AWS token.
- `persist-credentials: false`: the checkout does not leave the GitHub token on disk for later steps to steal.
- **Every action is pinned to a full commit SHA**, and every scanner image to a **digest** (`@sha256:...`). Tags can be moved: in March 2026 attackers hijacked the version tags of the popular `trivy-action` (CVE-2026-33634) and every pipeline using a tag ran their code. A SHA or digest cannot be moved. Dependabot keeps them current.
- **The image that is deployed is the image that was scanned.** Job 5 saves it, job 6 loads that exact file. It is never rebuilt between scan and deploy.
- AWS access uses **OIDC**: GitHub gets a 1-hour token. No AWS keys are stored in GitHub.

`.github/workflows/pipeline.yml`

```bash
mkdir -p .github/workflows
```

```yaml
# ParcelPoint DevSecOps pipeline
#   1. Secrets        TruffleHog (whole git history)
#   2. Code           pytest + coverage, Semgrep (SAST)
#   3. Dependencies   OSV-Scanner on the hash-locked requirements
#   4. Infrastructure terraform fmt/validate, Checkov (Terraform, Dockerfile, this workflow)
#   5. Image          Docker build, Syft SBOM, Grype scan of that SBOM
#   6. Deploy         push the SAME scanned image to ECR, update AWS Lambda, smoke test
#                     (main branch only, through the "production" environment, OIDC login)
# Any finding at the gate's threshold fails the run and nothing after it runs.
name: parcelpoint-pipeline

on:
  push:
    branches: [main]
  pull_request:
  workflow_dispatch:

permissions:
  contents: read # least privilege by default; jobs ask for more only if needed

concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true

env:
  # Every third-party tool is pinned to an exact version AND digest.
  # A tag can be moved by an attacker; a digest cannot. Dependabot proposes updates.
  TRUFFLEHOG_IMAGE: trufflesecurity/trufflehog:3.100.1@sha256:9c7a8325d43a4af2960d3f21d61a08981d8a1bf0542e007efa2e47097e386452
  SEMGREP_IMAGE: semgrep/semgrep:1.187.0@sha256:0c8dfa7aa1ca8c50233ec9110e8cd88d139dedd603d56507493f74c6f4b3e062
  OSV_IMAGE: ghcr.io/google/osv-scanner:v2.7.1@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde
  CHECKOV_IMAGE: bridgecrew/checkov:3.4.14@sha256:3f1d4443b31f76a125764803a786f1370a0fe84627d531e8890b7b5d35f73511
  SYFT_IMAGE: anchore/syft:v1.57.2@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a
  GRYPE_IMAGE: anchore/grype:v0.122.1@sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c

jobs:
  secrets-scan:
    name: 1. Secrets (TruffleHog)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0 # scan the whole git history, not only the last commit
          persist-credentials: false
      - name: TruffleHog - fail on any verified, unverified or unknown secret
        run: |
          docker run --rm -v "$PWD:/repo" \
            -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
            "$TRUFFLEHOG_IMAGE" git file:///repo \
            --results=verified,unverified,unknown --fail --no-update

  code-checks:
    name: 2. Tests and SAST (pytest, Semgrep)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"
          cache: pip
          cache-dependency-path: app/requirements*.txt
      - name: Install (app dependencies are hash-checked)
        working-directory: app
        run: |
          pip install --require-hashes -r requirements.txt
          pip install -r requirements-dev.txt
      - name: Unit tests (fail if coverage < 85%)
        working-directory: app
        run: pytest -q --cov=src --cov-fail-under=85
      - name: Lockfile is up to date with requirements.in
        working-directory: app
        run: |
          # start from the current lock so only real changes show up
          cp requirements.txt /tmp/requirements.check
          pip-compile -q --generate-hashes --strip-extras --allow-unsafe \
            -o /tmp/requirements.check requirements.in
          diff <(grep -v '^#' requirements.txt) <(grep -v '^#' /tmp/requirements.check) \
            || { echo "::error::requirements.txt is stale. Run pip-compile (see GUIDE.md 1.2)."; exit 1; }
      - name: Semgrep - public Python rules + our own rules (fail on any finding)
        run: |
          docker run --rm -v "$PWD:/src" -w /src "$SEMGREP_IMAGE" \
            semgrep scan --config p/python --config .semgrep/ \
            --exclude-rule python.lang.maintainability.useless-inner-function \
            --error --metrics=off --exclude app/tests app
        # Exception: that maintainability rule misreads FastAPI's decorated inner
        # functions (routes, middleware) as unused. It is not a security rule.

  dependency-scan:
    name: 3. Dependencies (OSV-Scanner)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: OSV-Scanner - fail on any known vulnerability in the locked dependencies
        run: |
          docker run --rm -v "$PWD:/src" "$OSV_IMAGE" scan source \
            --config /src/osv-scanner.toml --lockfile /src/app/requirements.txt

  iac-scan:
    name: 4. Infrastructure (Terraform, Checkov)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: hashicorp/setup-terraform@dfe3c3f87815947d99a8997f908cb6525fc44e9e # v4.0.1
      - name: terraform fmt + validate
        working-directory: infra
        run: |
          terraform fmt -check -recursive
          terraform init -backend=false -input=false
          terraform validate
      - name: Checkov - Terraform, Dockerfile and GitHub Actions (fail on any failed check)
        run: |
          docker run --rm -v "$PWD:/src" -w /src "$CHECKOV_IMAGE" \
            --directory . --framework terraform dockerfile github_actions \
            --skip-path infra/.terraform --skip-download --compact --quiet

  build-and-scan:
    name: 5. Image (build, SBOM, Grype)
    needs: [secrets-scan, code-checks, dependency-scan, iac-scan] # every gate must pass first
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Build image (version = commit)
        run: |
          docker build --pull --platform linux/amd64 --provenance=false --sbom=false \
            --build-arg APP_VERSION="${GITHUB_SHA::12}" -t "parcelpoint:${GITHUB_SHA}" app
      - name: Syft - Software Bill of Materials (what is inside the image)
        run: |
          docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD:/out" \
            "$SYFT_IMAGE" "parcelpoint:${GITHUB_SHA}" \
            -o syft-json=/out/sbom.syft.json -o spdx-json=/out/sbom.spdx.json
      - name: Grype - fail on fixable HIGH or CRITICAL vulnerabilities
        run: |
          docker run --rm -v "$PWD:/out" "$GRYPE_IMAGE" sbom:/out/sbom.syft.json \
            --config /out/.grype.yaml --fail-on high --only-fixed
      - name: Save the scanned image for the deploy job
        run: docker save "parcelpoint:${GITHUB_SHA}" | gzip > image.tar.gz
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: sbom
          path: sbom.*.json
          retention-days: 30
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        if: github.event_name == 'push' && github.ref == 'refs/heads/main'
        with:
          name: image
          path: image.tar.gz
          retention-days: 1

  deploy:
    name: 6. Deploy (AWS Lambda)
    needs: [build-and-scan]
    # main branch only, and only once the AWS side exists (Phase 5)
    if: github.event_name == 'push' && github.ref == 'refs/heads/main' && vars.AWS_ROLE_ARN != ''
    runs-on: ubuntu-latest
    environment: production # the AWS role only trusts jobs in this environment
    permissions:
      contents: read
      id-token: write # lets GitHub request a short-lived AWS token (OIDC)
    env:
      AWS_REGION: ${{ vars.AWS_REGION }}
    steps:
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          name: image
      - name: Load the exact image that was scanned
        run: gunzip -c image.tar.gz | docker load

      - name: Get AWS credentials (OIDC, no stored keys)
        uses: aws-actions/configure-aws-credentials@dc15517bef6b1d2dbba9c6871a971c61ecfbc08e # v6.3.2
        with:
          role-to-assume: ${{ vars.AWS_ROLE_ARN }}
          aws-region: ${{ vars.AWS_REGION }}

      - name: Push to ECR (immutable tag = commit)
        run: |
          ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
          REGISTRY="$ACCOUNT.dkr.ecr.$AWS_REGION.amazonaws.com"
          aws ecr get-login-password | docker login --username AWS --password-stdin "$REGISTRY"
          REMOTE="$REGISTRY/parcelpoint:${GITHUB_SHA::12}"
          docker tag "parcelpoint:${GITHUB_SHA}" "$REMOTE"
          docker push "$REMOTE"
          echo "REMOTE=$REMOTE" >> "$GITHUB_ENV"

      - name: Update the Lambda function
        run: |
          aws lambda update-function-code --function-name parcelpoint \
            --image-uri "$REMOTE" --query LastUpdateStatus --output text
          aws lambda wait function-updated-v2 --function-name parcelpoint
          echo "Deployed $REMOTE"

      - name: Smoke test the live URL
        run: |
          URL=$(aws lambda get-function-url-config --function-name parcelpoint \
            --query FunctionUrl --output text)
          echo "App URL: $URL" | tee -a "$GITHUB_STEP_SUMMARY"
          WANT="${GITHUB_SHA::12}"
          for _ in $(seq 1 12); do
            GOT=$(curl -fsS "$URL" | jq -r .version || true)
            [ "$GOT" = "$WANT" ] && break
            echo "live version is '$GOT', waiting for $WANT"; sleep 5
          done
          [ "$GOT" = "$WANT" ] || { echo "::error::new version is not live"; exit 1; }
          curl -fsS "${URL}healthz"
          # Security checks on the live app, not just the code:
          curl -sI "${URL}healthz" | grep -qi '^strict-transport-security' \
            || { echo "::error::security headers missing"; exit 1; }
          CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "${URL}api/v1/shipments" \
            -H 'Content-Type: application/json' -d '{}')
          [ "$CODE" = "401" ] || { echo "::error::staff route answered $CODE without a key"; exit 1; }
          echo "Smoke test passed: version $GOT, headers present, staff route locked"
```

### 3.4 Run the same checks on your laptop first

Faster feedback than waiting for GitHub. From the repo root:

```bash
# 1. secrets in the git history
docker run --rm -v "$PWD:/repo" \
  -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
  trufflesecurity/trufflehog:3.100.1 git file:///repo --results=verified,unverified,unknown --fail --no-update

# 2. SAST
docker run --rm -v "$PWD:/src" -w /src semgrep/semgrep:1.187.0 \
  semgrep scan --config p/python --config .semgrep/ \
  --exclude-rule python.lang.maintainability.useless-inner-function \
  --error --metrics=off --exclude app/tests app

# 3. dependencies
docker run --rm -v "$PWD:/src" ghcr.io/google/osv-scanner:v2.7.1 \
  scan source --config /src/osv-scanner.toml --lockfile /src/app/requirements.txt
```

Each prints its findings and exits with `0` when clean.

> Why the `--exclude-rule` on Semgrep? That one rule is about code style, not security, and it misreads FastAPI's decorated inner functions as unused. Excluding **one named rule**, with a comment saying why, is a documented exception. Turning Semgrep off would not be. (Checkov comes in Phase 5, once there is Terraform to scan.)

Commit and push:

```bash
git add .github .semgrep osv-scanner.toml .grype.yaml
git commit -m "Add DevSecOps pipeline"
git push
```

✅ **Verify**

- Repo → **Actions** tab → open the latest run.
- Jobs 1, 2 and 3 are green.
- Job 4 is red ("No such file or directory" for `infra`). That is expected until Phase 5.

---

## Phase 4: Docker, SBOM and image scanning (Day 3)

### 4.1 Dockerfile

Security choices:
- **2 stages**: the final image has no compilers or build tools.
- **Base image pinned by digest**, and OS patches applied at build time (`apt-get upgrade`).
- Dependencies installed with `--require-hashes`, then **pip is removed** (one less package to patch).
- Runs as a **non-root** user, and the app code is owned by root, so even if an attacker gets code execution the app cannot modify itself.
- `--no-server-header`: the server does not advertise its name and version.
- The **AWS Lambda Web Adapter** is copied in. It lets this normal web server run on Lambda without any code changes. Outside Lambda it does nothing, so the same image runs on your laptop.
- The app version (the git commit) is baked in at build time, so the live app can always tell you exactly which code it is running.

`app/Dockerfile`

```dockerfile
# ---- stage 1: install the locked, hash-checked dependencies into a virtualenv ----
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
COPY requirements.txt .
# pip itself is removed afterwards: it is not needed at runtime, so one less thing to patch
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --require-hashes -r requirements.txt \
 && /opt/venv/bin/python -m pip uninstall -y pip

# ---- stage 2: small runtime image, no build tools, non-root user ----
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

# AWS Lambda Web Adapter: lets this normal web server run on Lambda unchanged.
# Outside Lambda it does nothing, so the same image runs on your laptop too.
COPY --from=public.ecr.aws/awsguru/aws-lambda-adapter:1.1.0@sha256:17cfd08eff1dfea3f6a9a1e9c65fdac80aa4919b6085e746615530f43f57d2f1 /lambda-adapter /opt/extensions/lambda-adapter

# Pull in OS security fixes released after the base image was built
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*
RUN groupadd --system --gid 10001 app && useradd --system --uid 10001 --gid app --no-create-home app

ARG APP_VERSION=dev
ENV PATH="/opt/venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    APP_VERSION=$APP_VERSION PORT=8080 AWS_LWA_READINESS_CHECK_PATH=/healthz

COPY --from=build /opt/venv /opt/venv
WORKDIR /app
# Code stays owned by root: the app user can read it but cannot change it
COPY src/ ./src/
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz').status==200 else 1)"
CMD ["uvicorn", "src.app:app", "--host", "0.0.0.0", "--port", "8080", "--no-server-header"]
```

`app/.dockerignore` (tests and dev files never go into the image)

```text
tests/
__pycache__/
*.pyc
.pytest_cache/
.coverage
.venv/
requirements-dev.txt
requirements.in
```

### 4.2 Build and run it locally

`--platform linux/amd64` matches the Lambda architecture. On an Apple Silicon Mac it is slower (emulated) but works.

```bash
docker build --pull --platform linux/amd64 --provenance=false --sbom=false \
  --build-arg APP_VERSION=local -t parcelpoint:local app

docker run -d --name pp -p 8080:8080 --read-only --tmpfs /tmp \
  -e API_KEY=dev-only-key parcelpoint:local
curl http://127.0.0.1:8080/            # {"service":"parcelpoint","version":"local"}
curl -I http://127.0.0.1:8080/healthz  # security headers, no "server:" header
docker exec pp id                      # uid=10001(app): not root
docker exec pp touch /app/src/x        # Read-only file system: good
docker rm -f pp
```

`--read-only` makes the whole container file system read-only, like Lambda does. The app still works, which proves it does not need to write anywhere except `/tmp`.

### 4.3 SBOM and vulnerability scan

An **SBOM** (Software Bill of Materials) is a list of every package inside the image, with versions. When the next big vulnerability is announced, you can answer "are we affected?" in seconds by searching the SBOM, instead of rebuilding and guessing. Many governments and large customers now require one.

```bash
# Syft: write the SBOM in 2 formats (Syft's own, and the SPDX standard)
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD:/out" \
  anchore/syft:v1.57.2 parcelpoint:local \
  -o syft-json=/out/sbom.syft.json -o spdx-json=/out/sbom.spdx.json

# Grype: scan the SBOM, fail on fixable HIGH/CRITICAL
docker run --rm -v "$PWD:/out" anchore/grype:v0.122.1 sbom:/out/sbom.syft.json \
  --config /out/.grype.yaml --fail-on high --only-fixed
echo "Grype exit code: $?"

# Are we affected by a problem in, say, openssl? Search the SBOM:
grep -o '"name":"openssl[^"]*","version":"[^"]*"' sbom.syft.json | sort -u
```

Exit code `0` = clean. `1` = it found something.

**If Grype finds HIGH issues in OS packages** (for example `openssl` or `libzstd`): rebuild with `--pull --no-cache` so you get the newest base image and patches. `--only-fixed` means you only fail on problems that actually have a fix. Say this in your demo: "We block on what we can fix, and track the rest."

### 4.4 Push

```bash
git checkout -b add-docker
git add app/Dockerfile app/.dockerignore
git commit -m "Add hardened Dockerfile"
git push -u origin add-docker
```

Open a pull request on GitHub and watch the checks. Job 4 is still red (no `infra/` yet), which is fine for now. Merge the PR.

✅ **Verify**

- Locally: `curl` shows `"version":"local"`, `id` is not root, `touch` fails, Grype exit code `0`.
- `sbom.spdx.json` exists (and is git-ignored, so it is not committed).
- On GitHub: jobs 1 to 3 green.

---

## Phase 5: Terraform + AWS Lambda deploy (Days 4 and 5)

### 5.1 What gets built (and why it is cheap)

| Resource | Purpose |
|---|---|
| ECR repository | private image store, scan on push, immutable tags, KMS-encrypted |
| Lambda function + function URL | runs the container only when a request arrives; public HTTPS address |
| DynamoDB table | stores shipments; encrypted, point-in-time recovery on |
| KMS customer-managed key | encrypts the table, the secret, the Lambda settings and the logs |
| SSM SecureString | API key, generated by Terraform, never in code |
| CloudWatch log group | app logs, kept 14 days, encrypted |
| IAM role for the function | may only touch its own table, its own secret, its own logs |
| GitHub OIDC provider + role | lets **only your repo's production environment** deploy |

Cost: about **$1 per month** (the KMS key, prorated by the hour). Lambda, DynamoDB, X-Ray and ECR stay inside the AWS free tier at capstone traffic. There is nothing to "switch off" at night: Lambda costs nothing when nobody calls it.

> **Why Lambda?** For a small API with bursty traffic, serverless is cheaper and has nothing to patch underneath. The trade-off: a public URL with no IP filtering, so the app itself must handle auth (it does) and you cap how many copies can run (`reserved_concurrency`, see `variables.tf`).

### 5.2 The Terraform files

```bash
mkdir infra
```

`infra/versions.tf`

```hcl
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
  # State is kept locally for this capstone. It contains the generated API key,
  # so it is git-ignored. A team would use an encrypted S3 backend with locking.
}

provider "aws" {
  region = var.region
  default_tags {
    tags = {
      project    = "parcelpoint"
      managed_by = "terraform"
    }
  }
}
```

`infra/variables.tf`

```hcl
variable "region" {
  description = "AWS region to deploy into"
  type        = string
  default     = "us-east-1"
}

variable "github_repo" {
  description = "Your GitHub repo as owner/name, e.g. kings/parcelpoint"
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$", var.github_repo))
    error_message = "Use the form owner/name, with no https:// and no .git."
  }
}

variable "create_oidc_provider" {
  description = "Set to false if your AWS account already has the GitHub OIDC provider"
  type        = bool
  default     = true
}

variable "reserved_concurrency" {
  description = <<-EOT
    Maximum copies of the function running at once. Caps cost if someone floods
    the public URL. New AWS accounts often have an account limit of only 10 and
    cannot reserve any; leave it at -1 (no reservation) in that case.
  EOT
  type        = number
  default     = -1
}
```

`infra/kms.tf`

```hcl
# One customer-managed KMS key encrypts everything that holds data or secrets:
# the DynamoDB table, the API key in SSM, the Lambda environment and the logs.
# Cost: $1 per month (prorated), and you control who may use it.
resource "aws_kms_key" "app" {
  description             = "ParcelPoint data and secrets"
  enable_key_rotation     = true
  deletion_window_in_days = 7
  policy                  = data.aws_iam_policy_document.kms.json
}

resource "aws_kms_alias" "app" {
  name          = "alias/parcelpoint"
  target_key_id = aws_kms_key.app.key_id
}

data "aws_iam_policy_document" "kms" {
  # Accepted: in a KMS KEY policy, resources = "*" means "this key only", and the
  # kms:* statement for the account root is the AWS default that lets IAM manage the key.
  # checkov:skip=CKV_AWS_111: key policy, "*" is this key only
  # checkov:skip=CKV_AWS_356: key policy, "*" is this key only
  # checkov:skip=CKV_AWS_109: AWS default account-admin statement for key policies
  # Standard first statement: lets IAM policies in this account control the key.
  # Without it nobody (not even you) could manage the key later.
  statement {
    sid       = "AccountAdmin"
    actions   = ["kms:*"]
    resources = ["*"] # in a key policy, "*" means "this key"
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }
  # CloudWatch Logs may use the key, but only for our function's log group.
  statement {
    sid       = "CloudWatchLogsForOurLogGroup"
    actions   = ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["logs.${var.region}.amazonaws.com"]
    }
    condition {
      test     = "ArnEquals"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:aws:logs:${var.region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda/parcelpoint"]
    }
  }
}
```

`infra/ecr.tf`

```hcl
# Private image registry. Tags are immutable, so a tag always means the exact
# image that passed the pipeline. AWS also scans each image on push.
resource "aws_ecr_repository" "app" {
  name                 = "parcelpoint"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = true # lets "terraform destroy" remove it even with images inside

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "KMS" # AWS-managed KMS key, no extra cost
  }
}

# Lambda pulls the image from ECR, so the repository must allow it,
# and only for this one function.
resource "aws_ecr_repository_policy" "lambda_pull" {
  repository = aws_ecr_repository.app.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "LambdaPull"
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
      Condition = {
        StringLike = {
          "aws:sourceArn" = "arn:aws:lambda:${var.region}:${data.aws_caller_identity.current.account_id}:function:parcelpoint"
        }
      }
    }]
  })
}

# Keep storage costs down: only the 10 newest images are kept.
resource "aws_ecr_lifecycle_policy" "app" {
  repository = aws_ecr_repository.app.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep the last 10 images"
      selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = 10 }
      action       = { type = "expire" }
    }]
  })
}
```

`infra/data.tf`

```hcl
# Shipments live in DynamoDB: serverless, pay per request, free tier covers this project.
resource "aws_dynamodb_table" "shipments" {
  name         = "parcelpoint-shipments"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "tracking_code"

  attribute {
    name = "tracking_code"
    type = "S"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.app.arn
  }

  point_in_time_recovery {
    enabled = true # restore to any second in the last 35 days
  }

  deletion_protection_enabled = false # true in production; false so teardown works
}

# The API key is generated here and stored encrypted in SSM Parameter Store.
# The app reads it at start-up. It never appears in code, the image,
# Lambda environment variables or GitHub.
resource "random_password" "api_key" {
  length  = 32
  special = false
}

resource "aws_ssm_parameter" "api_key" {
  name   = "/parcelpoint/api_key"
  type   = "SecureString"
  key_id = aws_kms_key.app.arn
  value  = random_password.api_key.result
}
```

`infra/lambda.tf`

```hcl
data "aws_caller_identity" "current" {}

resource "aws_cloudwatch_log_group" "app" {
  # checkov:skip=CKV_AWS_338: 14 days is enough for a capstone and keeps cost near zero; production would keep 1 year
  name              = "/aws/lambda/parcelpoint"
  retention_in_days = 14
  kms_key_id        = aws_kms_key.app.arn
}

# ---------- the function's own role: least privilege ----------
data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "app" {
  name               = "parcelpoint-lambda"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
}

data "aws_iam_policy_document" "app" {
  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.app.arn}:*"]
  }
  statement {
    sid       = "ShipmentsTableOnly"
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem"]
    resources = [aws_dynamodb_table.shipments.arn]
  }
  statement {
    sid       = "ReadApiKey"
    actions   = ["ssm:GetParameter"]
    resources = [aws_ssm_parameter.api_key.arn]
  }
  statement {
    sid       = "UseOurKmsKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.app.arn]
  }
  statement {
    sid       = "Tracing"
    actions   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords"]
    resources = ["*"] # X-Ray does not support resource-level permissions
  }
}

resource "aws_iam_role_policy" "app" {
  name   = "parcelpoint-runtime"
  role   = aws_iam_role.app.id
  policy = data.aws_iam_policy_document.app.json
}

# ---------- the function ----------
resource "aws_lambda_function" "app" {
  # checkov:skip=CKV_AWS_116: a DLQ only applies to async invokes; this function is only called synchronously over HTTPS
  # checkov:skip=CKV_AWS_117: the function reaches only AWS APIs (DynamoDB, SSM); a VPC would need NAT or endpoints (about $7 each per month)
  # checkov:skip=CKV_AWS_272: Lambda code signing does not support container images; integrity comes from immutable, scanned ECR tags
  function_name = "parcelpoint"
  role          = aws_iam_role.app.arn
  package_type  = "Image"
  image_uri     = "${aws_ecr_repository.app.repository_url}:initial" # CI replaces this
  architectures = ["x86_64"]
  memory_size   = 512
  timeout       = 15

  reserved_concurrent_executions = var.reserved_concurrency
  kms_key_arn                    = aws_kms_key.app.arn # encrypts the environment variables

  environment {
    variables = {
      TABLE_NAME    = aws_dynamodb_table.shipments.name
      API_KEY_PARAM = aws_ssm_parameter.api_key.name # the NAME, not the secret
    }
  }

  tracing_config {
    mode = "Active"
  }

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.app.name
  }

  # The pipeline deploys new images, so Terraform must not roll them back.
  lifecycle {
    ignore_changes = [image_uri]
  }

  depends_on = [aws_iam_role_policy.app, aws_ecr_repository_policy.lambda_pull]
}

# ---------- public HTTPS URL ----------
# Anyone may call the URL (customers track parcels without logging in).
# Writes are protected inside the app by the API key.
resource "aws_lambda_function_url" "app" {
  # checkov:skip=CKV_AWS_258: public by design (customers track parcels); staff routes need the API key, checked in the app
  function_name      = aws_lambda_function.app.function_name
  authorization_type = "NONE"
}

# Since October 2025 a public URL needs both permissions below.
resource "aws_lambda_permission" "url" {
  # checkov:skip=CKV_AWS_301: public by design, see the function URL above
  statement_id           = "FunctionURLAllowPublicAccess"
  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.app.function_name
  principal              = "*"
  function_url_auth_type = "NONE"
}

resource "aws_lambda_permission" "url_invoke" {
  # checkov:skip=CKV_AWS_301: only callable through the function URL (invoked_via_function_url)
  statement_id             = "FunctionURLInvokeAllowPublicAccess"
  action                   = "lambda:InvokeFunction"
  function_name            = aws_lambda_function.app.function_name
  principal                = "*"
  invoked_via_function_url = true
}
```

`infra/github_oidc.tf`

```hcl
# GitHub Actions gets short-lived AWS credentials through OIDC.
# No AWS access keys are ever stored in GitHub.
resource "aws_iam_openid_connect_provider" "github" {
  count          = var.create_oidc_provider ? 1 : 0
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

locals {
  oidc_provider_arn = var.create_oidc_provider ? aws_iam_openid_connect_provider.github[0].arn : "arn:aws:iam::${data.aws_caller_identity.current.account_id}:oidc-provider/token.actions.githubusercontent.com"
}

data "aws_iam_policy_document" "github_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [local.oidc_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    # Only jobs that run in the "production" GitHub environment of YOUR repo.
    # The environment only allows the main branch (set up in Phase 5).
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_repo}:environment:production"]
    }
  }
}

resource "aws_iam_role" "github_deploy" {
  name                 = "parcelpoint-github-deploy"
  assume_role_policy   = data.aws_iam_policy_document.github_trust.json
  max_session_duration = 3600
}

# Least privilege: push to ONE repository and update ONE function.
data "aws_iam_policy_document" "github_deploy" {
  statement {
    sid       = "EcrLogin"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"] # this action does not support resource-level permissions
  }
  statement {
    sid = "EcrPush"
    actions = [
      "ecr:BatchCheckLayerAvailability", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart",
      "ecr:CompleteLayerUpload", "ecr:PutImage", "ecr:BatchGetImage",
      "ecr:GetDownloadUrlForLayer",
    ]
    resources = [aws_ecr_repository.app.arn]
  }
  statement {
    sid = "DeployFunction"
    actions = [
      "lambda:UpdateFunctionCode", "lambda:GetFunction",
      "lambda:GetFunctionConfiguration", "lambda:GetFunctionUrlConfig",
    ]
    resources = [aws_lambda_function.app.arn]
  }
}

resource "aws_iam_role_policy" "github_deploy" {
  name   = "deploy-parcelpoint"
  role   = aws_iam_role.github_deploy.id
  policy = data.aws_iam_policy_document.github_deploy.json
}
```

`infra/outputs.tf`

```hcl
output "github_role_arn" {
  description = "Paste this into the GitHub environment variable AWS_ROLE_ARN"
  value       = aws_iam_role.github_deploy.arn
}

output "ecr_repository_url" {
  value = aws_ecr_repository.app.repository_url
}

output "function_url" {
  description = "Public HTTPS address of the API"
  value       = aws_lambda_function_url.app.function_url
}

output "region" {
  value = var.region
}

output "api_key_command" {
  description = "Run this to see the API key for staff requests"
  value       = "aws ssm get-parameter --name ${aws_ssm_parameter.api_key.name} --with-decryption --query Parameter.Value --output text --region ${var.region}"
}
```

`infra/terraform.tfvars.example`

```hcl
# Copy to terraform.tfvars (git-ignored) and fill in.
github_repo = "YOUR_GITHUB_USERNAME/parcelpoint"
region      = "us-east-1"
# Only if your account's Lambda concurrency limit is 1000 (check Service Quotas):
# reserved_concurrency = 5
```

### 5.3 The security exceptions register

Checkov runs about 300 checks on this repo. 10 are skipped, each with an inline `# checkov:skip=ID: reason` comment next to the resource. This is what real teams do: an exception is **visible, specific to one resource, and explained**. It is never a global "turn this check off". Copy this table into your README or slides:

| Check | Resource | Why it is accepted |
|---|---|---|
| CKV_AWS_111, 356, 109 | KMS key policy | In a key policy `*` means "this key"; the root statement is the AWS default. False positives. |
| CKV_AWS_338 | log group | 14-day retention keeps cost near zero; production would keep 1 year. |
| CKV_AWS_116 | Lambda | Dead-letter queues apply to async calls only; this function is called over HTTPS. |
| CKV_AWS_117 | Lambda | No private resources to reach; a VPC would need NAT or endpoints (about $7 each per month). |
| CKV_AWS_272 | Lambda | Code signing is not supported for container images; immutable, scanned ECR tags give integrity. |
| CKV_AWS_258, 301 ×2 | function URL | Public by design (customers track parcels). Staff routes need the API key. |

See what Checkov reports, from the repo root:

```bash
docker run --rm -v "$PWD:/src" -w /src bridgecrew/checkov:3.4.14 \
  --directory . --framework terraform dockerfile github_actions \
  --skip-path infra/.terraform --compact --quiet
```

You should see `Failed checks: 0` for all three frameworks, and `Skipped checks: 10` for Terraform.

### 5.4 Apply it (2 steps, because of a chicken-and-egg problem)

A Lambda function that runs a container cannot be created until an image exists in ECR, and ECR does not exist until Terraform creates it. So: create ECR first, push one image by hand, then create everything else.

```bash
cd infra
cp terraform.tfvars.example terraform.tfvars
```

Edit `terraform.tfvars`: put your GitHub `username/parcelpoint`.

```bash
terraform init
terraform fmt -check
terraform validate

# Step 1: only the image registry
terraform apply -target=aws_ecr_repository.app      # type: yes
```

> Terraform warns that `-target` is for exceptional cases. This is one: a one-time bootstrap. Never use `-target` for normal changes.

Push the first image, tagged `initial`:

```bash
cd ..
REGION=us-east-1
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
REGISTRY="$ACCOUNT.dkr.ecr.$REGION.amazonaws.com"
aws ecr get-login-password --region "$REGION" | docker login --username AWS --password-stdin "$REGISTRY"
docker build --pull --platform linux/amd64 --provenance=false --sbom=false \
  -t "$REGISTRY/parcelpoint:initial" app
docker push "$REGISTRY/parcelpoint:initial"
```

Step 2: everything else.

```bash
cd infra
terraform plan        # read it: about 17 resources to add
terraform apply       # type: yes
```

Copy the outputs. You need `github_role_arn`, `function_url` and `region`.

> Error "EntityAlreadyExists ... oidc-provider"? Your account already has GitHub OIDC. Add `create_oidc_provider = false` to `terraform.tfvars` and apply again.

Try the live app (the `initial` image reports version `dev`):

```bash
URL=$(terraform output -raw function_url)
KEY=$(aws ssm get-parameter --name /parcelpoint/api_key --with-decryption \
  --query Parameter.Value --output text)
curl "$URL"
curl -X POST "${URL}api/v1/shipments" -H "X-API-Key: $KEY" -H "Content-Type: application/json" \
  -d '{"recipient_name":"Chinedu Eze","destination_city":"Enugu","weight_kg":1.2}'
cd ..
```

The first call can take 2 to 3 seconds (a "cold start"). Later calls are fast.

### 5.5 Connect GitHub to AWS, with an approval gate

**1. Variables.** Repo → **Settings → Secrets and variables → Actions → Variables tab → New repository variable**:

| Name | Value |
|---|---|
| `AWS_ROLE_ARN` | the `github_role_arn` output |
| `AWS_REGION` | e.g. `us-east-1` |

These are **variables, not secrets**: a role ARN is not a password. The trust policy is what protects it.

**2. The production environment.** Repo → **Settings → Environments → New environment** → name it exactly `production`:
- **Deployment branches and tags** → Selected branches → add `main`.
- **Required reviewers** → add yourself (and a teammate if you have one). Now every deploy waits for a human to click **Approve**.

The AWS role trusts only `repo:YOUR_USERNAME/parcelpoint:environment:production`. A workflow on another branch, a fork or a different repo cannot get AWS credentials, even if someone copies your workflow file.

### 5.6 Deploy

```bash
git checkout -b add-infra
git add infra
git commit -m "Add Terraform for Lambda, DynamoDB, KMS and GitHub OIDC"
git push -u origin add-infra
```

Open a PR. Jobs 1 to 5 should be green (job 6 does not run on PRs). Merge it. The run on `main` builds, scans, then **waits for your approval**. Click **Review deployments → Approve**. It pushes the scanned image to ECR, updates Lambda and smoke-tests the live URL.

✅ **Verify**

- Actions → the `main` run → all 6 jobs green.
- The run summary shows `App URL: https://....lambda-url.us-east-1.on.aws/`.
- Run page → **Artifacts** → `sbom` is there.
- From your laptop:

```bash
curl https://<your-url>/
```

`version` is the first 12 characters of your merge commit. That is the exact code that passed every check.

- Track the shipment you created in 5.4 (data is in DynamoDB, so it survived the new deploy):

```bash
curl https://<your-url>/api/v1/track/PP-XXXXXXXXXX
```

- AWS console → ECR → parcelpoint → your image shows a scan result.
- AWS console → CloudWatch → Log groups → `/aws/lambda/parcelpoint`: you see tracking codes in the logs, never names.

### 5.7 Make the checks mandatory

Repo → **Settings → Rules → Rulesets → New branch ruleset** (or Settings → Branches → Add rule):
- Target: `main` (Default branch)
- Require a pull request before merging
- Require status checks to pass: add `1. Secrets (TruffleHog)`, `2. Tests and SAST (pytest, Semgrep)`, `3. Dependencies (OSV-Scanner)`, `4. Infrastructure (Terraform, Checkov)`, `5. Image (build, SBOM, Grype)`
- Block force pushes

You add this now, not earlier, because job 4 could not pass before the `infra/` folder existed. Now nobody (including you) can merge code that fails a security check. From here on, work on a branch and open a pull request.

✅ **Verify**

Open a small test PR (for example, edit the README). The **Merge** button stays disabled until all 5 checks are green.

---

## Phase 6: Break it on purpose (Day 6)

This is the best part of your demo. Each one shows a gate stopping a real problem. Do each on its own branch, open a PR, screenshot the red check, then close the PR **without merging** and delete the branch.

**A. Leaked AWS key → TruffleHog**

```bash
git checkout main && git pull
git checkout -b demo-secret
# The values are split so this guide itself does not trip TruffleHog.
printf 'AWS_ACCESS_KEY_ID = "%s%s"\nAWS_SECRET_ACCESS_KEY = "%s%s"\n' \
  AKIA 2E0A8F3B244C9986 q8Tc0fJ3vLx9RkP2mWb7 Zs4YhN6aGdE1uQiK5oVt > app/src/config.py
cat app/src/config.py   # a fake but real-looking AWS key pair
git add . && git commit -m "demo: leaked key" && git push -u origin demo-secret
```

TruffleHog reports `Found unverified result`, `Detector Type: AWS`, with the file, line and commit. ("Unverified" means it tried the key against AWS and it did not work. A **verified** result would mean a live key: rotate it immediately.)
If GitHub push protection blocks the push itself, that is a win too: screenshot it. The fake key stays in this branch's history, which is why you delete the branch afterwards.

**B. Someone "simplifies" the auth check → Semgrep (your own rule)**

```bash
git checkout main && git checkout -b demo-sast
sed -i.bak 's/not hmac.compare_digest(supplied, key.encode())/supplied != key.encode()/' app/src/app.py
rm app/src/app.py.bak
git diff
git add . && git commit -m "demo: plain compare" && git push -u origin demo-sast
```

All 42 tests still **pass** (the app still works!), but Semgrep fails with `secret-compared-with-equals`. Say this in the demo: "Tests check what code does. SAST checks how it does it. A plain `!=` leaks timing information an attacker can measure."

**C. Vulnerable library → OSV-Scanner**

```bash
git checkout main && git checkout -b demo-cve
echo 'jinja2==3.1.2' >> app/requirements.in
cd app && pip-compile --generate-hashes --strip-extras --allow-unsafe -o requirements.txt requirements.in && cd ..
git add . && git commit -m "demo: old jinja2" && git push -u origin demo-cve
```

OSV-Scanner lists several advisories for jinja2 3.1.2 (sandbox escapes and XSS, for example CVE-2024-22195 and CVE-2024-56326), each with the fixed version.

**D. "Just give it admin" → Checkov**

```bash
git checkout main && git checkout -b demo-iac
cat >> infra/lambda.tf <<'TF'

# DEMO ONLY: "just give it admin" to make a permissions error go away
resource "aws_iam_role_policy" "demo_admin" {
  name = "demo-admin"
  role = aws_iam_role.app.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
TF
git add . && git commit -m "demo: admin policy" && git push -u origin demo-iac
```

Checkov fails 9 checks on that one resource, including `CKV_AWS_62: IAM policies that allow full "*-*" administrative privileges` and `CKV_AWS_286: privilege escalation`.

**E. Old, unpatched base image → Grype**

```bash
git checkout main && git checkout -b demo-image
sed -i.bak -e 's#^FROM python:3.12-slim@sha256:[a-f0-9]*#FROM python:3.12.0-slim#' \
  -e '/apt-get upgrade/d' app/Dockerfile && rm app/Dockerfile.bak
git diff
git add . && git commit -m "demo: old base image" && git push -u origin demo-image
```

Jobs 1 to 4 pass, then job 5 fails: Grype lists dozens of fixable HIGH and CRITICAL problems in the 2023 base image. This shows why the base image is pinned and patched.

**F. (Optional) The approval gate**

Merge any harmless change (for example a README line) to `main`. When job 6 waits for approval, click **Review deployments → Reject**. Screenshot it: nothing reaches AWS without a human saying yes.

Cleanup after screenshots:

```bash
git checkout main
git branch -D demo-secret demo-sast demo-cve demo-iac demo-image
git push origin --delete demo-secret demo-sast demo-cve demo-iac demo-image
```

✅ **Verify**

You have 5 screenshots of red checks, each naming the problem, and the deploy job never ran for any of them.

---

## Phase 7: Teardown (after the presentation)

Lambda costs nothing when idle, so you can leave the app up until your presentation. Afterwards, destroy everything:

```bash
cd infra
terraform destroy        # type: yes
```

Then:
- Remove the GitHub variables `AWS_ROLE_ARN` and `AWS_REGION` so the pipeline skips the deploy.
- If you used an IAM user access key on your laptop, delete it in IAM.

> The KMS key is not deleted at once: AWS waits 7 days (`deletion_window_in_days`) in case you made a mistake. That is a safety feature. It is shown as "Pending deletion".

✅ **Verify**

```bash
aws lambda list-functions --query 'Functions[].FunctionName'
aws ecr describe-repositories --query 'repositories[].repositoryName'
aws dynamodb list-tables
```

None should list anything `parcelpoint`. Check Billing in a day or two: it should show cents, not dollars.

---

## Phase 8: Day-by-day plan

Times are Lagos time (WAT). Adjust the days to your deadline; the order matters more than the dates.

| Day | Work | Done when |
|---|---|---|
| 1 | Phase 0 + 1 + 2 | 42 tests pass locally, code on GitHub |
| 2 | Phase 3 | jobs 1 to 3 green, local scans run |
| 3 | Phase 4 | image runs read-only, SBOM made, Grype clean |
| 4 | Phase 5.1 to 5.4 | both `terraform apply` steps worked, live URL answers |
| 5 | Phase 5.5 to 5.7 | pipeline deploys after your approval, ruleset on |
| 6 | Phase 6 + README + screenshots | 5 red-check screenshots |
| 7 | Rehearse demo twice, then Phase 7 after presenting | smooth 7-minute run |

Tip: work in 2-hour blocks (for example 9–11 AM and 7–9 PM WAT). Commit at the end of each block, even if it is not finished.

**Splitting the work in a group of 3 or 4**

| Role | Owns | Phases |
|---|---|---|
| App + tests | `app/src`, `app/tests`, lockfile | 1, 6B, 6C |
| Pipeline | workflow, Semgrep rules, exception files | 3, 4, 6A, 6E |
| Cloud | Terraform, AWS, GitHub environment | 5, 6D, 7 |
| Lead / presenter | README, exceptions register, demo script, screenshots | 8, 9 |

Everyone works on branches and reviews each other's pull requests. That is the workflow you will use in a real job.

**If you are short on time**, cut in this order: the ruleset, Phase 6F, Phase 6E, the required reviewer. Never cut the tests, the scans or the teardown.

---

## Phase 9: Demo / presentation script (7 minutes)

**Before you start:** app deployed, Actions tab open, 5 break-it screenshots ready, a terminal with the `curl` commands typed, the SBOM downloaded.

**1. The problem (30 seconds)**
"Most teams check security at the end, just before release. Problems found late cost the most to fix. ParcelPoint shows security built into every step, from the first line of code to the live URL."

**2. The app (45 seconds)**
Show `app.py` briefly. "A parcel-tracking API. Staff create and update shipments with an API key; customers track with a code. Security is in the code: constant-time key checks, strict validation that never echoes input, a public view that hides personal data, unguessable codes, and a state machine against business-logic abuse." Show the tests: "42 tests, most of them test a security control."

**3. The pipeline (2 minutes)**
Show the diagram at the top of this guide, then a green run in Actions.
"Every push runs 4 gates in parallel: TruffleHog for secrets in the whole history, tests and Semgrep for the code, OSV-Scanner for the dependencies, Checkov for the Terraform, Dockerfile and the pipeline itself. Then we build the image, produce an SBOM with Syft and scan it with Grype. Only then, and only after a human approves, does it deploy."
Point out: "Our dependencies are locked with hashes, every action is pinned to a commit SHA and every scanner to a digest, because of real supply-chain attacks like the trivy-action tag hijack in March 2026. And the image we deploy is the exact file we scanned."

**4. Proof it works (1.5 minutes)**
Show the 5 red-check screenshots. "A leaked AWS key, caught. A plain string compare that all tests passed, caught by our own Semgrep rule. A vulnerable jinja2, caught. An admin policy, caught by Checkov. An old base image, caught by Grype. In each case, nothing was deployed."

**5. Deployment (1.5 minutes)**
"Terraform builds the AWS side: Lambda behind a public HTTPS URL, DynamoDB, a customer-managed KMS key that encrypts the data, the secret, the settings and the logs, and IAM roles that can only touch their own resources."
"GitHub logs in to AWS with OIDC, so there are no AWS keys anywhere, and only our production environment on main can deploy."
Run `curl <url>` live. "The version is the exact commit that passed every check."
Then: "The pipeline smoke-tests the live app too: right version, security headers present, and the staff route refuses a request with no key."

**6. Trade-offs and next steps (45 seconds)**
"We accepted 10 Checkov findings, each documented next to the resource with a reason. For example, the URL is public by design, so auth is in the app. Next I would add a WAF with rate limiting, DAST with OWASP ZAP against the live URL, image signing with Cosign, and remote Terraform state."

**Likely questions and short answers**

- *Why OIDC instead of access keys?* Keys can leak and never expire. OIDC tokens last 1 hour and only work for this repo's production environment.
- *What is an SBOM for?* When the next Log4Shell happens, we search the SBOM and know in seconds whether we are affected and where.
- *Why hashes in requirements.txt?* If a package on PyPI is replaced by a malicious one with the same version number, the hash no longer matches and the install fails.
- *Why `--only-fixed`?* We block on what we can fix today. Unfixed issues are tracked, not ignored forever.
- *What if a scanner has a false positive?* A narrow, documented exception reviewed in a PR, like the KMS key policy skips. Never turn the scanner off.
- *How is the API key protected?* Generated by Terraform, encrypted in SSM with our KMS key, read by the app at start-up. It is not in the code, the image, the Lambda settings or GitHub.
- *Why Lambda and not containers on a server?* Nothing to patch underneath, costs nothing when idle, scales by itself. The trade-off is a public endpoint, handled by app-level auth and a concurrency cap.

---

## Phase 10: Troubleshooting

| Problem | Fix |
|---|---|
| `Not authorized to perform sts:AssumeRoleWithWebIdentity` | `github_repo` in tfvars must be exactly `owner/name`; the environment must be named exactly `production`; the run must be on `main`. |
| Job 6 does not run | `AWS_ROLE_ARN` / `AWS_REGION` repository variables missing, or it is a PR (expected). |
| Job 6 waits forever | It needs your approval: run page → **Review deployments**. |
| "requirements.txt is stale" | You edited `requirements.in` without re-running `pip-compile` (Phase 1.2). Run it and commit both files. |
| `THESE PACKAGES DO NOT MATCH THE HASHES` | Someone edited `requirements.txt` by hand. Re-run `pip-compile`. |
| Lambda create fails: "image manifest ... not supported" | The image was pushed with attestations. Rebuild with `--provenance=false --sbom=false` and push again. |
| Lambda create fails: "Source image ... does not exist" | Step 1 of 5.4 was skipped: push the `initial` image first. |
| `reserved concurrency ... below its minimum value` | Your account limit is 10. Set `reserved_concurrency = -1` (the default). |
| Live URL returns `{"Message":"Forbidden"}` | The two `aws_lambda_permission` resources are missing. `terraform apply` again. |
| Live URL returns 500 / 502 | CloudWatch → `/aws/lambda/parcelpoint`. Usually a missing permission (SSM, KMS or DynamoDB). |
| Smoke test: "new version is not live" | Lambda was still switching versions. Re-run the job; if it repeats, check the logs as above. |
| OSV-Scanner fails on a new advisory | Upgrade that package in `requirements.in` to the fixed version, re-run `pip-compile`, run the tests, commit. |
| Grype fails on OS packages | `docker build --pull --no-cache`. If no fix exists yet, `--only-fixed` already skips it. |
| TruffleHog flags a test value | Use an obviously fake value that does not look like a real key format. |
| Checkov fails after you add a resource | Read the check ID and fix it. Only if you truly accept the risk, add `# checkov:skip=ID: reason` inside that resource. |
