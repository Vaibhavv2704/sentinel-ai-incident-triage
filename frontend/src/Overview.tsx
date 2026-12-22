import { useState } from "react";
import {
  Activity,
  ArrowRight,
  Bell,
  CheckCircle2,
  ChevronRight,
  Clock3,
  CreditCard,
  Database,
  Globe,
  Layers,
  Search,
  ShieldCheck,
  ShoppingCart,
  TriangleAlert,
  Undo2,
  KeyRound,
  RotateCw,
  type LucideIcon,
} from "lucide-react";
import {
  type Incident,
  age,
  date,
  names,
  pending,
  service,
  severity,
  status,
  titleOf,
} from "./api";

export function Badge({ level }: { level: string }) {
  return (
    <span title={severity[level]} className={"badge " + level}>
      <i />
      {level}
    </span>
  );
}
export function ServiceIcon({ value }: { value: string }) {
  const Icon =
    (
      {
        payments: CreditCard,
        auth: KeyRound,
        gateway: Globe,
        notifications: Bell,
        "user-db": Database,
        checkout: ShoppingCart,
      } as Record<string, LucideIcon>
    )[value] || Layers;
  return (
    <span className={"tile " + value}>
      <Icon size={17} />
    </span>
  );
}
export function History({
  items,
  recent = false,
}: {
  items: Incident[];
  recent?: boolean;
}) {
  const [search, setSearch] = useState(""),
    [level, setLevel] = useState("");
  const rows = recent
    ? items.slice(0, 8)
    : items.filter(
        (i) =>
          (!level || level === i.policy.severity) &&
          [
            i.id,
            i.analysis.title,
            i.input.report,
            i.policy.category,
            ...i.matched.map(service),
          ]
            .join(" ")
            .toLowerCase()
            .includes(search.toLowerCase()),
      );
  return (
    <section className="panel history">
      <div className="paneltitle">
        {recent ? (
          <>
            <h2>Recent incidents</h2>
            <a className="link" href="#history">
              View all <ArrowRight size={14} />
            </a>
          </>
        ) : (
          <>
            <label className="search">
              <Search size={16} />
              <input
                aria-label="Search incidents"
                placeholder="Search incidents or services"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </label>
            <select
              aria-label="Severity"
              value={level}
              onChange={(e) => setLevel(e.target.value)}
            >
              <option value="">All severities</option>
              {Object.keys(severity).map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
          </>
        )}
      </div>
      <div className="incident columns">
        <span>Incident</span>
        <span>Severity</span>
        <span>Status</span>
        <span>Reported</span>
        <span />
      </div>
      {rows.map((i) => (
        <a key={i.id} href={"#" + i.id} className="incident">
          <div className="flex gap-3 items-center min-w-0">
            <ServiceIcon value={i.matched[0]} />
            <div className="min-w-0">
              <strong title={titleOf(i)} className="block truncate">
                {titleOf(i)}
              </strong>
              <small className="flex gap-2 items-center mt-1">
                <span className="mono">{i.id}</span>
                <b>·</b>
                {service(i.matched[0])}
              </small>
            </div>
          </div>
          <Badge level={i.policy.severity} />
          <span className={"status " + status(i).split(" ")[0]}>
            {status(i) === "Approval" ? (
              <Clock3 />
            ) : status(i) === "Triaged" ? (
              <CheckCircle2 />
            ) : (
              <TriangleAlert />
            )}
            {status(i)}
          </span>
          <small title={date(i.created)}>{age(i.created)}</small>
          <ChevronRight size={15} className="dim" />
        </a>
      ))}
      {!rows.length && (
        <div className="empty">
          No incidents found.{" "}
          <a className="link" href="#new">
            New incident
          </a>
        </div>
      )}
    </section>
  );
}

function Spark({
  items,
  count,
}: {
  items: Incident[];
  count: (i: Incident) => number;
}) {
  const data = Array.from({ length: 25 }, (_, n) =>
    items.reduce((sum, i) => {
      const age = (Date.now() - Date.parse(i.created)) / 3600000;
      return sum + (age >= 24 - n && age < 28 - n ? count(i) : 0);
    }, 0),
  );
  const points = data.map((v, n) => [
    n * 4,
    33 - (28 * v) / Math.max(...data, 1),
  ]);
  const line = points
    .map(([x, y], n) =>
      n
        ? "C" +
          (x - 2) +
          " " +
          points[n - 1][1] +
          " " +
          (x - 2) +
          " " +
          y +
          " " +
          x +
          " " +
          y
        : "M0 " + y,
    )
    .join(" ");
  return (
    <svg
      className="spark"
      viewBox="0 0 96 36"
      role="img"
      aria-label="Last 24 hours, four-hour rolling counts"
    >
      <title>
        Four-hour rolling counts by report time, last 24h · {data.join(", ")}
      </title>
      <path d={line + " V36 H0 Z"} fill="currentColor" opacity=".09" />
      <path
        d={line}
        stroke="currentColor"
        strokeWidth="1.8"
        fill="none"
        strokeLinecap="round"
      />
    </svg>
  );
}
function Distribution({ items }: { items: Incident[] }) {
  let offset = 0;
  const levels = Object.keys(severity).map((level) => {
    const value = items.filter((i) => i.policy.severity === level).length;
    const start = offset,
      percent = (100 * value) / (items.length || 1);
    offset += percent;
    return { level, value, start, percent };
  });
  return (
    <section className="panel distribution">
      <h2>Severity breakdown</h2>
      <div className="ringbody">
        <div className="donut">
          <svg viewBox="0 0 120 120">
            <circle
              cx="60"
              cy="60"
              r="53"
              fill="none"
              stroke="#272d39"
              strokeWidth="11"
            />
            {levels.map(
              ({ level, start, percent }) =>
                percent > 0 && (
                  <circle
                    key={level}
                    className={level}
                    cx="60"
                    cy="60"
                    r="53"
                    pathLength="100"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="11"
                    strokeDasharray={
                      Math.max(percent - 1, percent * 0.75) + " 100"
                    }
                    strokeDashoffset={-start}
                    transform="rotate(-90 60 60)"
                  />
                ),
            )}
          </svg>
          <div>
            <strong>{items.length}</strong>
            <small>Total</small>
          </div>
        </div>
        <div className="legend">
          {levels.map(({ level, value }) => (
            <div key={level}>
              <i className={level} />
              <span>
                {level} {severity[level]}
              </span>
              <strong>{value}</strong>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
export function Overview({ items }: { items: Incident[] }) {
  const queue = items.flatMap((i) => pending(i).map((a) => ({ i, a })));
  const metrics: [string, LucideIcon, string, (i: Incident) => number][] = [
    ["Active incidents", Activity, "blue", () => 1],
    [
      "Critical incidents",
      TriangleAlert,
      "red",
      (i) => Number(i.policy.severity === "P0"),
    ],
    ["Pending approvals", Clock3, "amber", (i) => pending(i).length],
    [
      "Mock actions run",
      CheckCircle2,
      "green",
      (i) => i.actions.filter((a) => a.state === "Executed").length,
    ],
  ];
  return (
    <>
      <div className="metrics">
        {metrics.map(([label, Icon, color, count]) => (
          <div className={"panel metric " + color} key={label}>
            <div className="flex items-center gap-2">
              <Icon size={17} />
              <span>{label}</span>
            </div>
            <div className="flex items-end justify-between mt-4">
              <strong>{items.reduce((v, i) => v + count(i), 0)}</strong>
              <Spark count={count} items={items} />
            </div>
          </div>
        ))}
      </div>
      <div className="overview">
        <History items={items} recent />
        <div className="rail">
          <Distribution items={items} />
          <section className="panel queue">
            <div className="paneltitle">
              <h2>Approval queue</h2>
              <span className="counter">{queue.length}</span>
            </div>
            {queue.slice(0, 3).map(({ i, a }) => {
              const Icon =
                a.tool === "page_service_owner"
                  ? Bell
                  : a.tool === "propose_service_restart"
                    ? RotateCw
                    : Undo2;
              return (
                <a href={"#" + i.id} key={i.id + a.id} className="queueitem">
                  <span className="tile">
                    <Icon size={16} />
                  </span>
                  <div className="grow">
                    <strong>{names[a.tool]}</strong>
                    <small className="block mt-1">
                      {i.id} · {service(i.matched[0])}
                    </small>
                  </div>
                  <ChevronRight size={15} />
                </a>
              );
            })}
            {!queue.length && (
              <div className="empty">
                <ShieldCheck className="mx-auto mb-2" />
                No pending approvals
              </div>
            )}
            <a className="link foot" href="#approvals">
              Review approvals <ArrowRight size={14} />
            </a>
          </section>
        </div>
      </div>
    </>
  );
}
