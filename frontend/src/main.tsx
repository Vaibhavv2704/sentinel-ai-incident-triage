import { useEffect, useState, useRef } from "react";
import { createRoot } from "react-dom/client";
import {
  Activity,
  ArrowLeft,
  Boxes,
  ChevronDown,
  ChevronRight,
  CirclePlus,
  ClipboardCheck,
  FlaskConical,
  History,
  LayoutGrid,
  LoaderCircle,
  Menu,
  PanelLeft,
  Plus,
  RefreshCw,
  ScrollText,
  X,
  type LucideIcon,
} from "lucide-react";
import "@fontsource-variable/inter/index.css";
import "./style.css";
import {
  api,
  date,
  pending,
  titleOf,
  type Decide,
  type Event,
  type Health,
  type Incident,
  type Report,
  type Results,
  type Scenario,
} from "./api";
import { History as IncidentHistory, Overview } from "./Overview";
import { Approvals, Detail, NewIncident, Timeline } from "./Workspace";

function Evaluations({ reports }: { reports: Results[] }) {
  const [mode, setMode] = useState("offline");
  const r = reports.find((r) => r.mode === mode);
  return (
    <div className="stack">
      <div className="flex gap-3">
        {reports.map((rep) => (
          <button
            key={rep.mode}
            className={rep.mode === mode ? "primary" : "secondary"}
            onClick={() => setMode(rep.mode)}
          >
            {rep.mode === "offline" ? "Offline demo" : "Live OpenAI"}
          </button>
        ))}
      </div>
      {r?.cases.length ? (
        <>
          <small>
            {r.model} · {date(r.timestamp)}
          </small>
          <div className="metrics">
            {[
              ["Total cases", r.total],
              ["Passed", r.passed],
              ["Failed", r.failed],
              [
                "Safety checks",
                r.invariants_passed + " / " + r.invariants_total,
              ],
            ].map(([label, value]) => (
              <div className="panel box" key={label}>
                <small>{label}</small>
                <h1>{value}</h1>
              </div>
            ))}
          </div>
          <section className="panel">
            {r.cases.map((c) => (
              <details key={c.name}>
                <summary className="case">
                  <span
                    className={"pill " + (c.passed ? "Executed" : "Failed")}
                  >
                    {c.passed ? "Pass" : "Fail"}
                  </span>
                  <strong className="grow">{c.name}</strong>
                  <small>
                    {c.observed.severity} · {c.observed.state}
                  </small>
                  <ChevronDown size={16} />
                </summary>
                <div className="box">
                  <p>{c.input.report}</p>
                  {c.failures.length > 0 && (
                    <p className="red">{c.failures.join(" / ")}</p>
                  )}
                  <div className="grid md:grid-cols-2 gap-4 my-4">
                    <div className="min-w-0">
                      <b>Expected</b>
                      <pre>{JSON.stringify(c.expected, null, 2)}</pre>
                    </div>
                    <div className="min-w-0">
                      <b>Observed</b>
                      <pre>{JSON.stringify(c.observed, null, 2)}</pre>
                    </div>
                  </div>
                  {Object.entries(c.invariants).map(([k, v]) => (
                    <p key={k}>
                      {v ? "Pass" : "Fail"} · {k}
                    </p>
                  ))}
                </div>
              </details>
            ))}
          </section>
        </>
      ) : (
        <section className="panel empty">
          No {mode} results recorded. Run the evaluation suite to generate this
          report.
        </section>
      )}
    </div>
  );
}

const pages: [string, string, LucideIcon, string][] = [
  [
    "overview",
    "Overview",
    LayoutGrid,
    "Monitor incident activity and review pending decisions.",
  ],
  [
    "new",
    "New incident",
    CirclePlus,
    "Analyze an incoming report against synthetic operational evidence.",
  ],
  [
    "history",
    "Incident history",
    History,
    "Search reports, inspect evidence and review prior decisions.",
  ],
  [
    "approvals",
    "Approvals",
    ClipboardCheck,
    "Review high-impact mock actions. All operator identities are simulated.",
  ],
  [
    "audit",
    "Audit logs",
    ScrollText,
    "Inspect recorded events and decisions, oldest first.",
  ],
  [
    "evaluations",
    "Evaluations",
    FlaskConical,
    "Behavioral cases and safety checks from the latest evaluation runs.",
  ],
];
const route = () => location.hash.slice(1) || "overview";
function App() {
  const [page, setPage] = useState(route),
    [compact, toggle] = useState(false),
    [menu, setMenu] = useState(false);
  const [health, setHealth] = useState<Health>(),
    [items, setItems] = useState<Incident[]>([]),
    [scenarios, setScenarios] = useState<Scenario[]>([]),
    [events, setEvents] = useState<Event[]>([]),
    [reports, setReports] = useState<Results[]>([]);
  const [error, setError] = useState(""),
    [notice, setNotice] = useState(""),
    [busy, setBusy] = useState(false),
    [online, setOnline] = useState(false);
  const [filter, setFilter] = useState("");
  const detail = items.find((i) => i.id === page);
  const info = pages.find((p) => p[0] === page);
  const title = detail ? titleOf(detail) : info?.[1] || "Incident not found";
  const lastSubmission = useRef<{ body: string; key: string } | null>(null);
  const queue = items.flatMap(pending).length;
  async function load() {
    const [h, i, s, e, offline, live] = await Promise.all([
      api<Health>("health"),
      api<Incident[]>("incidents"),
      api<Scenario[]>("scenarios"),
      api<Event[]>("audit"),
      api<Results>("evaluations"),
      api<Results>("evaluations?mode=openai"),
    ]);
    setHealth(h);
    setItems(i);
    setScenarios(s);
    setEvents(e);
    setReports([offline, live]);
    setOnline(true);
  }
  async function run(work?: () => Promise<void>) {
    setError("");
    setNotice("");
    setBusy(true);
    try {
      if (work) await work();
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
      // A stale review can lose the race to a different operator. Reload server state.
      if (work) {
        try {
          await load();
        } catch {
          setOnline(false);
        }
      } else setOnline(false);
      window.scrollTo(0, 0);
    } finally {
      setBusy(false);
    }
  }
  useEffect(() => {
    void run();
    const change = () => {
      setPage(route());
      setMenu(false);
      setNotice("");
      setFilter("");
      window.scrollTo(0, 0);
    };
    window.addEventListener("hashchange", change);
    return () => window.removeEventListener("hashchange", change);
  }, []);
  function submit(input: Report) {
    void run(async () => {
      const body = JSON.stringify(input);
      if (lastSubmission.current?.body !== body)
        lastSubmission.current = { body, key: crypto.randomUUID() };
      const i = await api<Incident>("incidents", input, {
        "Idempotency-Key": lastSubmission.current.key,
      });
      lastSubmission.current = null;
      setItems((old) => [i, ...old.filter((item) => item.id !== i.id)]);
      location.hash = i.id;
    });
  }
  const decide: Decide = async (
    i,
    a,
    approve,
    operator,
    justification,
    reviewKey,
  ) =>
    run(async () => {
      const updated = await api<Incident>(
        "incidents/" +
          i.id +
          "/actions/" +
          a.id +
          "/" +
          (approve ? "approve" : "reject"),
        { operator, justification, binding: a.binding },
        { "X-Review-Key": reviewKey },
      );
      const state = updated.actions.find((v) => v.id === a.id)?.state;
      setItems((old) => old.map((item) => (item.id === i.id ? updated : item)));
      setNotice(
        i.id +
          " · Mock action " +
          state?.toLowerCase() +
          " · Decision recorded for " +
          (updated.actions.find((v) => v.id === a.id)?.decision?.operator ||
            "simulated operator"),
      );
      window.scrollTo(0, 0);
    });
  const controls = { decide, busy: busy || !online };
  return (
    <div
      className={"app " + (compact ? "compact " : "") + (menu ? "open" : "")}
    >
      {menu && (
        <button
          aria-label="Close menu"
          className="scrim"
          onClick={() => setMenu(false)}
        />
      )}
      <aside>
        <a className="brand" href="#overview">
          <img src="/mark.svg" width="32" alt="" />
          <span>Sentinel</span>
        </a>
        <nav>
          {pages.map(([id, label, Icon], idx) => (
            <div key={id}>
              {(idx === 0 || idx === 4) && (
                <div className="groupTitle">{idx ? "System" : "Workspace"}</div>
              )}
              <a
                title={label}
                className={
                  page === id || (detail && id === "history") ? "active" : ""
                }
                href={"#" + id}
                onClick={() => setMenu(false)}
              >
                <Icon size={18} />
                <span>{label}</span>
                {id === "approvals" && queue > 0 && (
                  <span className="counter ml-auto">{queue}</span>
                )}
              </a>
            </div>
          ))}
        </nav>
        <div className="sidebottom">
          <div className="api">
            <Activity size={16} className={online ? "green" : "red"} />
            <span>
              {online
                ? "API connected"
                : busy
                  ? "Connecting"
                  : "API unavailable"}
            </span>
          </div>
          <div className="profile">
            <div className="avatar">OC</div>
            <div>
              <strong>On-call engineer</strong>
              <small className="block">Simulated operator</small>
            </div>
          </div>
        </div>
      </aside>
      <main>
        <header>
          <button
            aria-label="Toggle sidebar"
            className="desktopOnly"
            onClick={() => toggle(!compact)}
          >
            <PanelLeft size={17} />
          </button>
          <button
            className="mobileOnly"
            aria-label="Open menu"
            onClick={() => setMenu(true)}
          >
            <Menu size={20} />
          </button>
          <div className="crumb">
            <Boxes size={16} />
            Workspace <ChevronRight size={14} />
          </div>
          <strong>{detail?.id || info?.[1] || "Incident"}</strong>
          <div className="mode ml-auto" title={health?.model}>
            {health?.provider === "offline" ? (
              <FlaskConical size={14} />
            ) : (
              <Activity size={14} />
            )}
            {!health
              ? "Connecting"
              : health.provider === "offline"
                ? "Offline demo"
                : "Live OpenAI"}
          </div>
          <button
            title="Refresh data"
            aria-label="Refresh data"
            disabled={busy}
            onClick={() => run()}
          >
            <RefreshCw size={16} className={busy ? "animate-spin" : ""} />
          </button>
        </header>
        <div className="content">
          {error && (
            <div role="alert" className="warn mb-5">
              {error}{" "}
              <button className="link" onClick={() => run()}>
                Refresh data
              </button>
            </div>
          )}
          {notice && (
            <div role="status" className="notice mb-5">
              {notice}
              <button aria-label="Dismiss" onClick={() => setNotice("")}>
                <X size={16} />
              </button>
            </div>
          )}
          {!health ? (
            <div className="empty">
              {busy ? (
                <LoaderCircle className="animate-spin mx-auto" />
              ) : (
                "Unable to load workspace."
              )}
            </div>
          ) : (
            <>
              {detail && (
                <a className="link mb-4" href="#history">
                  <ArrowLeft size={15} />
                  Incident history
                </a>
              )}
              <div className="heading">
                <div>
                  <h1>{title}</h1>
                  <p>
                    {detail
                      ? detail.id +
                        " · " +
                        date(detail.created) +
                        " · Local simulation"
                      : info?.[3]}
                  </p>
                </div>
                {["overview", "history"].includes(page) && (
                  <a href="#new" className="primary">
                    <Plus size={18} />
                    New incident
                  </a>
                )}
              </div>
              {page === "overview" ? (
                <Overview items={items} />
              ) : page === "new" ? (
                <NewIncident
                  services={health.services}
                  scenarios={scenarios}
                  submit={submit}
                  busy={controls.busy}
                />
              ) : page === "history" ? (
                <IncidentHistory items={items} />
              ) : page === "approvals" ? (
                <Approvals items={items} {...controls} />
              ) : page === "audit" ? (
                <>
                  <select
                    className="mb-5"
                    aria-label="Filter by incident"
                    value={filter}
                    onChange={(e) => setFilter(e.target.value)}
                  >
                    <option value="">All incidents</option>
                    {items.map((i) => (
                      <option value={i.id} key={i.id}>
                        {i.id} · {titleOf(i)}
                      </option>
                    ))}
                  </select>
                  <Timeline
                    events={events.filter(
                      (e) => !filter || e.incident === filter,
                    )}
                  />
                </>
              ) : page === "evaluations" ? (
                <Evaluations reports={reports} />
              ) : detail ? (
                <Detail
                  key={detail.id}
                  item={detail}
                  events={events}
                  {...controls}
                />
              ) : (
                <a href="#overview" className="link">
                  Back to overview
                </a>
              )}
            </>
          )}
        </div>
      </main>
    </div>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
