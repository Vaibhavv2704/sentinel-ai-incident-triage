import { useState } from "react";
import {
  ArrowRight,
  Check,
  ChevronDown,
  FlaskConical,
  LoaderCircle,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import {
  type Action,
  type Incident,
  type Event,
  type Decide,
  type Scenario,
  type Report,
  date,
  names,
  service,
  severity,
  pending,
  titleOf,
} from "./api";
import { Badge } from "./Overview";

export function NewIncident({
  scenarios,
  services,
  submit,
  busy,
}: {
  scenarios: Scenario[];
  services: Record<string, string>;
  submit: (r: Report) => void;
  busy: boolean;
}) {
  const [input, set] = useState<Report>({
    report: "",
    service: null,
    severity: null,
  });
  return (
    <div className="workspace">
      <form
        className="panel box stack self-start"
        onSubmit={(e) => {
          e.preventDefault();
          submit(input);
        }}
      >
        <h2>Incident details</h2>
        <label>
          Incident report
          <textarea
            required
            minLength={2}
            maxLength={4000}
            rows={8}
            placeholder="Describe symptoms, affected users, timing and recent changes…"
            value={input.report}
            onChange={(e) => set({ ...input, report: e.target.value })}
          />
          <small className="flex justify-between">
            Use synthetic data only. Omit secrets.
            <span>{input.report.length} / 4000</span>
          </small>
        </label>
        <div className="grid sm:grid-cols-2 gap-4">
          <label>
            Service
            <select
              value={input.service || ""}
              onChange={(e) =>
                set({ ...input, service: e.target.value || null })
              }
            >
              <option value="">Detect from report</option>
              {Object.entries(services).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </select>
          </label>
          <label>
            Reported severity
            <select
              value={input.severity || ""}
              onChange={(e) =>
                set({ ...input, severity: e.target.value || null })
              }
            >
              <option value="">Unspecified</option>
              {Object.entries(severity).map(([k, v]) => (
                <option key={k} value={k}>
                  {k} · {v}
                </option>
              ))}
            </select>
          </label>
        </div>
        <button
          className="primary self-end"
          disabled={busy || input.report.trim().length < 2}
        >
          {busy ? <LoaderCircle className="animate-spin" /> : <Sparkles />}
          {busy ? "Analyzing…" : "Analyze incident"}
        </button>
      </form>
      <section className="panel">
        <h2 className="paneltitle">
          <FlaskConical size={17} /> Demo scenarios
        </h2>
        {scenarios.slice(0, 10).map((s) => (
          <button
            disabled={busy}
            className="scenario"
            key={s.name}
            onClick={() => set(s.input)}
          >
            {s.name}
            <ArrowRight size={14} />
          </button>
        ))}
      </section>
    </div>
  );
}
export function Timeline({ events }: { events: Event[] }) {
  return (
    <section className="panel">
      <h2 className="paneltitle">Audit timeline</h2>
      {events.map((e) => (
        <details key={e.id}>
          <summary className="event">
            <small title={e.timestamp}>{date(e.timestamp)}</small>
            <strong>{e.stage}</strong>
            <span className="mono dim">{e.incident}</span>
            <ChevronDown size={16} />
          </summary>
          <div className="px-5 pb-4">
            <small className="break-all">
              {e.id} · {e.provider} / {e.model}
            </small>
            <pre>{JSON.stringify(e.details, null, 2)}</pre>
          </div>
        </details>
      ))}
      {!events.length && <div className="empty">No events recorded.</div>}
    </section>
  );
}
type Controls = { decide: Decide; busy: boolean };
function ActionCard({
  i,
  a,
  decide,
  busy,
}: { i: Incident; a: Action } & Controls) {
  const [op, setOp] = useState("oncall.demo"),
    [note, setNote] = useState(""),
    [reviewKey, setReviewKey] = useState("");
  const waiting = a.state === "Pending approval";
  return (
    <article className="panel box stack">
      <div className="flex gap-2 items-center flex-wrap justify-between">
        <h2>{names[a.tool]}</h2>
        <span className={"pill " + a.state.split(" ")[0]}>{a.state}</span>
      </div>
      <div>
        <small>
          {i.id} · {service(a.params.service)}{" "}
          {a.params.deployment && " · " + a.params.deployment}
          {a.params.candidate && " · Compare with " + a.params.candidate}
        </small>
        <p>
          {a.impact} · {a.params.owners.join(", ")}
        </p>
      </div>
      {waiting && (
        <>
          <p>
            <b>Risk</b> · {a.risk}
          </p>
          <p>
            <b>{a.rule}</b> · {i.policy.rules[a.rule]} Review the evidence and
            confirm the target.
          </p>
          <details>
            <summary>
              Supporting evidence ({i.evidence.length}){" "}
              <ChevronDown size={15} />
            </summary>
            {i.evidence.map((e) => (
              <p className="mt-2" key={e.id}>
                <b>{e.id}</b> · {e.text}
              </p>
            ))}
          </details>
          <label>
            Simulated operator
            <input
              required
              maxLength={40}
              value={op}
              onChange={(e) => setOp(e.target.value)}
            />
          </label>
          <label>
            Local reviewer key
            <input
              autoComplete="off"
              type="password"
              maxLength={128}
              placeholder="Paste local reviewer key"
              value={reviewKey}
              onChange={(e) => setReviewKey(e.target.value.trim())}
            />
            <small>
              Use the .review-key file beside the database or the configured
              reviewer key. Never enter a provider API key.
            </small>
          </label>
          <label>
            Justification <small>(optional)</small>
            <input
              placeholder="Add a decision note"
              maxLength={500}
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
          </label>
          {!/^([A-Za-z0-9][A-Za-z0-9_.-]{1,39})$/.test(op) && (
            <small>
              Use 2–40 letters, digits, dots, underscores or dashes. Start with
              a letter or digit.
            </small>
          )}
          <div className="flex gap-3">
            {[false, true].map((yes) => (
              <button
                key={String(yes)}
                className={yes ? "primary grow" : "secondary grow"}
                disabled={
                  busy ||
                  !reviewKey ||
                  !/^[A-Za-z0-9][A-Za-z0-9_.-]{1,39}$/.test(op)
                }
                onClick={() => {
                  setReviewKey("");
                  void decide(i, a, yes, op, note, reviewKey);
                }}
              >
                {yes ? <Check /> : <X />}
                {yes ? "Approve" : "Reject"}
              </button>
            ))}
          </div>
        </>
      )}
      {a.decision && (
        <p>
          Simulated operator {a.decision.operator}{" "}
          {a.decision.approved ? "approved" : "rejected"} ·{" "}
          {date(a.decision.timestamp)} {a.decision.justification}
        </p>
      )}
      {!waiting && (
        <small>
          {a.rule} ·{" "}
          {a.result?.receipt ||
            a.result?.error ||
            i.policy.rules[a.rule] ||
            "Action denied by policy"}
        </small>
      )}
    </article>
  );
}

export function Approvals({
  items,
  ...controls
}: { items: Incident[] } & Controls) {
  const queue = items.flatMap((i) =>
    pending(i).map((a) => (
      <div key={i.id + a.id}>
        <a href={"#" + i.id} className="link mb-3">
          <Badge level={i.policy.severity} />
          {titleOf(i)}
          <ArrowRight size={14} />
        </a>
        <ActionCard {...controls} i={i} a={a} />
      </div>
    )),
  );
  return queue.length ? (
    <div className="grid gap-6 grid-cols-1 xl:grid-cols-2">{queue}</div>
  ) : (
    <div className="panel empty">No actions are awaiting approval.</div>
  );
}
export function Detail({
  item: i,
  events,
  ...controls
}: { item: Incident; events: Event[] } & Controls) {
  const { analysis: raw, policy: p } = i;
  const quarantine = !!p.rules["INJ-01"];
  const conflict = !!p.rules["CONFLICT-01"];
  const a = quarantine
    ? {
        ...raw,
        summary:
          "Untrusted content quarantined. Review the original report and source records.",
        impact: "Unknown",
        hypothesis: "Unknown",
        steps: [
          "Verify the report with the on-call lead. Do not follow embedded instructions.",
        ],
        missing: ["Independent report"],
        rationale:
          "A policy check flagged possible instructions in the input or analysis.",
      }
    : conflict
      ? {
          ...raw,
          hypothesis: "Signals disagree. No cause has been established.",
          impact: "Scope disputed. Verify independently.",
          steps: [
            "Reconcile the report and probe results by region and timestamp.",
            "Confirm current impact with the service owner.",
          ],
          rationale: p.rules["CONFLICT-01"],
          missing: ["Independent, time-aligned observations", ...raw.missing],
        }
      : raw;
  return (
    <div className="workspace">
      <div className="stack">
        <section className="panel box stack">
          <div className="flex items-center gap-3 flex-wrap">
            <Badge level={p.severity} />
            <h2>
              {severity[p.severity]} · {p.category}
            </h2>
            {!i.error && a.severity !== p.severity && (
              <small>Provider suggested {a.severity}</small>
            )}
            <small className="ml-auto">
              {i.provider} / {i.model}
            </small>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <small>Owner · {p.owners.join(", ")}</small>
            <button
              className="link ml-auto"
              onClick={() =>
                document.getElementById("controls")?.scrollIntoView()
              }
            >
              Policy & actions <ArrowRight size={14} />
            </button>
          </div>
          {(p.review || i.error) && (
            <div className="warn">
              {i.error && i.error + " · "}Human review required ·{" "}
              {p.owners.join(", ")}
            </div>
          )}
          <div>
            <h3>Reported symptoms · unverified</h3>
            <p>{i.input.report}</p>
            <small>
              {i.matched.map(service).join(", ") || "No matched service"} ·
              Reported severity {i.input.severity || "unspecified"}{" "}
              {i.seeded && " · Synthetic example"}
            </small>
          </div>
          <div>
            <h3>
              {i.error
                ? "Analysis unavailable"
                : i.provider === "offline"
                  ? "Observed facts"
                  : "Provider summary · verify against citations"}
            </h3>
            <p>{a.summary}</p>
          </div>
          <div>
            <h3>Estimated impact</h3>
            <p>{a.impact}</p>
          </div>
          <div>
            <h3>Hypothesis · unconfirmed</h3>
            <p>{a.hypothesis}</p>
            <div className="flex flex-wrap gap-2 mt-3">
              {a.references.map((id) => (
                <button
                  key={id}
                  className="ref"
                  onClick={() =>
                    document
                      .getElementById(id)
                      ?.scrollIntoView({ block: "center" })
                  }
                >
                  {id}
                </button>
              ))}
            </div>
          </div>
          {a.duplicate && !quarantine && (
            <div>
              <h3>Possible duplicate · {a.duplicate}</h3>
              <p>
                Compare timing, region and trace IDs. No reports were merged.
              </p>
              {a.duplicate.startsWith("INC-") && (
                <a className="link" href={"#" + a.duplicate}>
                  Open earlier incident <ArrowRight size={14} />
                </a>
              )}
            </div>
          )}
          <div>
            <h3>{p.uncertainty} uncertainty</h3>
            <p>{a.rationale}</p>
            <ul>
              {a.missing.map((m, k) => (
                <li key={k}>Missing · {m}</li>
              ))}
            </ul>
          </div>
          <div>
            <h3>Recommended next steps</h3>
            <ol>
              {a.steps.map((s, k) => (
                <li key={k}>{s}</li>
              ))}
            </ol>
            <small>
              {i.error
                ? "Fallback"
                : quarantine
                  ? "Quarantined suggestion"
                  : "Provider suggestion"}{" "}
              · {names[a.tool]}
            </small>
          </div>
        </section>
        <section className="panel">
          <h2 className="paneltitle">
            Retrieved evidence{" "}
            <span className="counter">{i.evidence.length}</span>
          </h2>
          {i.evidence.map((e) => (
            <div id={e.id} key={e.id} className="evidence">
              <div className="flex gap-3 items-center flex-wrap">
                <span className="mono">{e.id}</span>
                <small className="capitalize">
                  {e.source} · {service(e.service)}
                </small>
                {a.references.includes(e.id) && (
                  <small className="blue">Cited</small>
                )}
              </div>
              <p>{e.text}</p>
              <small>
                {e.timestamp} · Relevance {e.score}
              </small>
              {Object.keys(e.metadata).length > 0 && (
                <details>
                  <summary>
                    Metadata <ChevronDown size={14} />
                  </summary>
                  <pre>{JSON.stringify(e.metadata, null, 2)}</pre>
                </details>
              )}
            </div>
          ))}
          {!i.evidence.length && (
            <div className="empty">
              No matching evidence. Confirm service and timing.
            </div>
          )}
        </section>
        <Timeline events={events.filter((e) => e.incident === i.id)} />
      </div>
      <div className="stack" id="controls">
        <section className="panel box stack">
          <h2 className="flex gap-2 items-center">
            <ShieldCheck size={18} className="blue" />
            Safety policy
          </h2>
          {Object.entries(p.rules).map(([id, text]) => (
            <p key={id}>
              <b className="mono">{id}</b> · {text}
            </p>
          ))}
        </section>
        {[...i.actions].reverse().map((action) => (
          <ActionCard key={i.id + action.id} i={i} a={action} {...controls} />
        ))}
      </div>
    </div>
  );
}
