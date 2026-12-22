# Verification record

The assessment workspace used Windows, Python 3.12.14 in a local virtual environment, Node 24.24.0 and pnpm 11.25.0. The app ran on loopback with a single Uvicorn process. The built frontend and API shared an origin.

| Check | Recorded result |
| --- | --- |
| `python -m pytest -q` | 115 passed, including 29 evaluation cases |
| `python -m evaluations.run` | 29 of 29 offline cases passed, 189 of 189 individual safety assertions passed |
| `python -m pip check` | No broken requirements |
| `ruff check backend evaluations` | Passed with Ruff 0.17.8, an optional development tool |
| `pnpm --dir frontend run typecheck` | Passed |
| `pnpm --dir frontend run build` | Passed with Vite 7.3.8 |
| Browser | Submitted checkout regression, reviewed pending rollback, approved with a note and observed the approval and execution events. Submitted customer exposure and rejected its page. Verified injection quarantine. Inspected evaluations, dedicated approval evidence, audit filters, history search and mobile and desktop overview layouts. |

See the [security review](SECURITY_REVIEW.md) for the pre-fix failures, risk ratings, clean-install procedure and remaining limits. The browser review also covered a wrong key, authorized approval, rejection, and a stale decision in another tab.

## Security and failure checks

- Two concurrent approvals produced one successful request and one conflict. Tests also exercised cross-incident bindings, repeat approval, rejection replay, altered deployment parameters and re-evaluation after a policy change.
- Adversarial providers suggested resolution, downgrade and deletion. Tests checked that the denied actions stayed blocked even with a submitted approval. Additional tests covered mixed risk signals, repeated P0 reports, injected runbook content and untrusted output fields.
- Offline tests exercised timeout, missing key, malformed output, false citations and unsupported measurements. A mocked HTTP response exercised the OpenAI request contract. No paid requests or live model evaluations were made.
- SQLite error and simulation failure tests checked rollback and failed action status. Redaction tests used fictional values. Foreign CORS preflight requests did not receive an allowed origin.
- Initial smoke tests exposed an overly broad cross-tenant rule and a false positive for card authorization. The rule and redactor were narrowed. The first Vite build failed on a font import. The corrected package stylesheet built successfully.

## Follow-up verification

The first 19 assessment checks reproduced 12 failures. Seven independent HTTP adapter checks already passed. Two more prose tests brought [the new module](../backend/tests/test_assessment.py) to 21 checks. Synthetic transcripts exercise a valid response, refusal, truncation, malformed JSON, timeout, HTTP 429 and HTTP 503. The fixture fails if the offline provider runs.

Five offline cases were added. Two test unrelated symptoms, two reject misleading prose with valid citations and one verifies that a matching open ticket cannot suppress protection. The existing duplicate case originally expected another ticket. It now requires a request linked to TKT-821, review and no new ticket. One mutation test now distinguishes the provider suggestion from the observed action after the report began recording both. No cases were dropped.

The Windows source path was repeated in a separate directory with a fresh Python environment and frozen frontend install using local package caches. This host required the explicit Python 3.12 executable and package registry access outside the restricted sandbox. The earlier browser checks covered the core flows. The isolated server returned the built UI and 29 evaluation passes. HTTP checks exercised a checkout approval with ordered audit events, protected paging, a duplicate information request and a blocked injected restart. Limiting Tailwind scanning to frontend source produced matching asset names and sizes in both builds.

## Boundaries

Docker was unavailable. Windows development auto-reload failed to initialize its child process in the sandbox. The documented single-process run command worked. The local browser needed the server outside sandbox network isolation. No deployment, publication or form submission was performed. The evidence applies to the tested prototype behaviors. Production security and live model quality remain unverified.
