# Sentinel | Decision support for on-call engineers

**The decision.** A report arrives just after a release. Did the release cause the spike? Who owns the affected service? Can remediation wait? Sentinel brings the observations, open questions and approval boundary into one review. The engineer keeps control of escalation and change.

### Scope

The slice starts at a single synthetic report and ends at an audited local action. A reviewer can compare a regression with a possible privacy breach or a sparse alert. The six-service snapshot includes owners, dependencies, health, deployments, runbooks, past incidents, alerts, metrics and open tickets. Production integrations and user management are outside this assessment.

### How a decision is made

1. **Deterministic intake** validates input and detects risks before redacting it. Service aliases narrow retrieval. Primary-service matches, keyword overlap, triggers and snapshot-relative freshness rank records. Identical stored reports can add a duplicate candidate. Every decision retains the retrieved snapshot.
2. **Provider analysis** supplies a structured classification, impact assessment, tentative cause, uncertainty, missing facts, ordered checks and one suggested tool name. The default offline fixture uses rules. The live adapter requests strict JSON from OpenAI. Pydantic, citation membership, service checks and a narrow measurement check reject invalid output.
3. **Policy** inspects the report, evidence and validated analysis. The most urgent detected severity wins. Security has a P1 floor. Widespread outages and data integrity risks have a P0 floor. Protected reports route to human owners. Conflicts prompt verification. Detected injection and failed analysis block all execution.
4. **Human authorization** gates simulated pages, rollbacks and restarts. Only a ticket or request for details may run automatically. Both decisions require a local reviewer key and a binding covering the evidence, incident, proposal and target. A SQLite write transaction checks current policy, records the decision and reserves a unique execution key. Resolution, downgrade and destructive tools have no executable handler.

### Trade-offs and next steps

One FastAPI process, SQLite and a React client keep the decision path inspectable. Append-only application events support replay review. A database administrator can still edit them. Keyword rules miss paraphrases and mishandle negation. Valid citations cannot establish causality. The shared reviewer key cannot identify an individual. Before real use, add authenticated roles, time-limited approvals, refreshed evidence, durable external delivery, independent audit storage and expert-reviewed evaluation cases.
