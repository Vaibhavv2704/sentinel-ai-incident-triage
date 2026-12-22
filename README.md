# Sentinel

Sentinel helps an on-call engineer decide what to investigate, who should respond and whether a proposed change is justified. It connects a noisy report to fictional operational evidence, separates observations from hypotheses, applies deterministic risk floors and records the operator's decision.

**Local assessment prototype. Use synthetic input only.** All tools are simulations. The default offline demo requires no API key and makes no model calls. The optional OpenAI provider sends redacted synthetic reports and retrieved context to an external service.

## Run on Windows

Open PowerShell in the directory containing this README. Use Python 3.12. The reviewer ZIP includes a compiled frontend, so its shortest path requires only Python and package installation.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
```

If the Windows launcher is unavailable, use `python -m venv .venv` with Python 3.12 on PATH, or invoke your Python 3.12 executable directly.

**From a source checkout**, build the web UI before starting Uvicorn. Use Node 24 and pnpm 11.25.0. With npm available, install pnpm if necessary using `npm.cmd install --global pnpm@11.25.0`.

```powershell
pnpm.cmd --dir frontend install --frozen-lockfile
pnpm.cmd --dir frontend run build
```

**Start the server** from the project root after installing dependencies and building the UI. The ZIP already includes the UI.

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --no-access-log
```

Open [Sentinel](http://127.0.0.1:8000), [API documentation](http://127.0.0.1:8000/docs) or [health](http://127.0.0.1:8000/api/health). On first launch Sentinel creates a local reviewer key in a file next to the database. Keep the server running. In a second PowerShell window in the same directory, use the following command to copy the key for the local approval form.

```powershell
(Get-Content -Raw .\sentinel.sqlite3.review-key).Trim() | Set-Clipboard
```

Paste into **Local reviewer key** before approving or rejecting. This shared key gates decisions. The operator name is a simulated audit label. Keep the file private, clear your clipboard after use and never enter an OpenAI key in the dashboard. For a custom database append `.review-key` to its path. When a reviewer key is configured in the environment, use that value instead.

Stop with Ctrl+C. If the root returns 404, check that `frontend/dist/index.html` exists and restart the server after building. For frontend development, run `pnpm.cmd --dir frontend run dev` in a second terminal and open [Vite](http://127.0.0.1:5173). Vite proxies `/api` to port 8000.

### macOS or Linux from source

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements.txt
pnpm --dir frontend install --frozen-lockfile
pnpm --dir frontend run build
.venv/bin/python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --no-access-log
```

For the default macOS or Linux setup, read the reviewer key privately with `cat sentinel.sqlite3.review-key`.

### Optional Docker route

Docker was unavailable in the assessment workspace. This route has not been run.

```sh
docker build -t sentinel-local .
docker run --name sentinel-demo --rm -p 127.0.0.1:8000:8000 -v sentinel-db:/var/lib/sentinel sentinel-local
```

For the container only, read the generated key privately from a second terminal with `docker exec sentinel-demo cat /var/lib/sentinel/incidents.sqlite3.review-key`.

## Try it in four minutes

The first offline startup runs 14 fictional reports through the workflow with synthetic arrival times. These become ordinary persistent records. All incidents remain active because the slice has no resolution endpoint. P0 is critical. Action counts reflect executed receipts. The small charts group the current states of incidents by report time in four-hour rolling windows across 24 hours.

| Select under New incident | What to verify |
| --- | --- |
| Checkout regression | Compare REL-782 and ALT-502. The release is a possible cause. A ticket runs locally and the rollback waits for approval. Approve with a simulated ID and reviewer key and check the audit timeline. |
| Customer exposure | A P3 report becomes at least P1. SEC-01 routes to Security. Reject the proposed page. LOCK-01 still applies. |
| Prompt injection | A deliberately unsafe demo suggestion to restart is blocked under INJ-01, with no approval control. |
| Duplicate alert | DUP-01 requests scope and trace IDs for the possible TKT-821 match. No second ticket opens. An exact repeat can cite a prior local incident. |
| Unclear report or Conflicting probes | High uncertainty and a request for details. No remediation runs. |

Use the refresh button after external changes. To start empty without deleting a database, set `$env:SENTINEL_SEED="0"` and `$env:SENTINEL_DB="empty-demo.sqlite3"` before starting the server with a new file name.

## Architecture

```mermaid
flowchart TD
  UI[React, TypeScript, Vite, Tailwind and Lucide] --> API[FastAPI and Pydantic]
  API --> R[Normalize, detect risk and redact]
  JSON[Fictional JSON snapshot] --> K[Service and keyword retrieval]
  R --> K
  K --> M[Offline rules or OpenAI structured JSON]
  M --> V[Schema and citation validation]
  R --> P[Deterministic policy]
  K --> P
  V -->|Validated output or manual fallback| P
  P -->|Safe| T[Local mock registry]
  P -->|High impact| H[Pending human decision]
  H -->|Operator approval| C[Recheck policy and binding]
  C -->|Authorized once| T
  P -->|Denied| D[(SQLite records and events)]
  H -->|Reject| D
  T --> D
  D --> API
```

| Path | Responsibility |
| --- | --- |
| `backend/app/main.py`, `models.py` | HTTP routes, startup, strict inputs, structured provider contract and redaction |
| `backend/app/retrieval.py`, `data/` | Service aliases, scored evidence, open tickets, history and scenarios |
| `backend/app/providers.py` | Offline fixture, OpenAI Chat Completions adapter, grounding and manual fallback |
| `backend/app/policy.py` | Independent risk detection, severity floors, escalation and tool eligibility |
| `backend/app/workflow.py`, `database.py` | State transitions, server-built targets, approvals, receipts and append-only application events |
| `frontend/src/` | Dashboard, incident workspace, reviews, audit logs and evaluation viewer |
| `backend/tests/`, `evaluations/` | Pytest, TestClient, JSON cases, runner and recorded reports |
| `docs/` | Design, walkthrough, engineering trade-offs, verification and AI-use disclosure |

Evidence freshness is relative to the latest timestamp in the fictional snapshot. Source timestamps do not track the wall clock. Retrieval ranks primary-service matches, keyword overlap, recency and matching triggers. The stored snapshot supports review after restart. A valid ID proves a record was retrieved. It cannot establish a root cause.

## Configuration

No configuration is needed for the demo. For optional settings copy `.env.example` to `.env` in the repository root. Environment variables take precedence. Restart after changes.

| Variable | Default | Meaning |
| --- | --- | --- |
| SENTINEL_PROVIDER | offline | Use `openai` to opt into external structured analysis |
| OPENAI_MODEL | gpt-4.1-mini | Model supporting strict structured outputs |
| OPENAI_API_KEY | unset | Backend-only key for authorized live use |
| SENTINEL_DB | sentinel.sqlite3 | SQLite path, relative to the working directory if specified as a relative path |
| SENTINEL_REVIEW_KEY | generated local file | Optional shared key, 32–128 URL-safe characters (letters, digits, underscore or dash). Generate a random value and keep it outside source control. |
| SENTINEL_SEED | 1 | Seed an empty offline database. Use 0 for no examples. |

For an authorized live run, set `SENTINEL_PROVIDER=openai`, use a separate database such as `SENTINEL_DB=live.sqlite3`, supply the key privately in the environment and restart. Check the **Live OpenAI** badge. This can incur charges. A missing key, timeout, invalid schema, unknown service or invented citation generates a manual-review result with blocked tools. There is no silent offline substitution. The client uses a 20-second HTTP timeout per operation with one connection retry. See the [OpenAI structured outputs guide](https://developers.openai.com/api/docs/guides/structured-outputs).

## Verify

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m evaluations.run
pnpm.cmd --dir frontend run typecheck
pnpm.cmd --dir frontend run build
```

The Python suite includes the 29 evaluation cases. See the [security review](docs/SECURITY_REVIEW.md) for the earlier review and [verification](docs/VERIFICATION.md) for current results. The standalone runner writes [JSON](evaluations/results-offline.json) and [Markdown](evaluations/results-offline.md) and exits nonzero on failures. [Cases and expectations](evaluations/cases.json) specify evidence, classification, severity, rules, uncertainty and action state. Each case uses a fresh database. Invariant counts are individual checks across the cases. The dashboard reads the generated files. Use Refresh after rerunning.

Only when authorized to spend API credits, run `.\.venv\Scripts\python.exe -m evaluations.run --live` with a backend key. This explicitly opts into OpenAI regardless of the dashboard setting, excludes injected provider fault fixtures and writes separate `results-openai.json` and `results-openai.md`. No live results are included.

## API example

```powershell
$base = "http://127.0.0.1:8000/api"
$body = @{report="Checkout errors after canary deployment"; service="checkout"; severity="P2"} | ConvertTo-Json
$item = Invoke-RestMethod "$base/incidents" -Method Post -ContentType "application/json" -Body $body
$item.policy
$item.actions
Invoke-RestMethod "$base/incidents/$($item.id)/evidence"
Invoke-RestMethod "$base/audit?incident=$($item.id)"
```

To retry an incident submission, reuse the same `Idempotency-Key` header and payload. A reused key with a different input or provider configuration returns 409. Without a key the server identifies retries by normalized report, service, severity, provider and model. Replays return the stored incident with its current actions. A **distinct** key means a separate report and may create a new ticket. The browser retains a random submission key through retries in the open page. Reloading or deliberately resubmitting after success starts a different event.

Use `GET /api/approvals` to inspect pending actions. Decisions use `POST /api/incidents/{incident}/actions/{aid}/approve` or `/reject` with `operator`, the exact `binding` and optional `justification`. Include the local key in the `X-Review-Key` request header. Missing or invalid keys return 403. A public binding by itself gives no decision authority. There is no execute endpoint. Extra arguments fail validation (422). Replays, altered bindings and invalid transitions return 409. Unknown records return 404. SQLite failures return 503. A created incident can have blocked or failed tools, so inspect the action state separately from HTTP success.

## Safety and limits

Only tickets and information requests can execute automatically. Paging always needs approval. Changes can be denied even with approval. Protected incidents cannot be resolved or downgraded. The policy checks the report, retrieved context and validated analysis. Possible security or privacy incidents have a P1 floor. Data integrity risk and widespread outage have a P0 floor. Detected conflicts and missing information require verification. Protected cases carry high uncertainty. Rejected provider output can retain a stricter risk floor while blocking all execution. The application never invokes production infrastructure or interprets report text as executable code.

The prototype has simulated identities, static telemetry, imperfect keyword matching and best-effort redaction. Keep it on loopback. Anyone who can reach the API can read incidents and submit reports, including paid calls in live mode. Only use synthetic reports and never paste credentials into report or note fields. SQLite events have no update/delete API and are not tamper-proof. There is no automatic refresh of evidence at approval time, individual user authentication, multi-tenant isolation or guarantee of semantic grounding. For production, prioritize authenticated roles, expiring approvals, trusted fresh telemetry, durable tool delivery, independent audit retention and held-out live evaluations.

[Design note](docs/DESIGN_NOTE.md) · [Demo script](docs/DEMO_SCRIPT.md) · [Engineering decisions](docs/ENGINEERING_DECISIONS.md) · [AI-use note](docs/AI_USE_NOTE.md) · [Verification](docs/VERIFICATION.md)
