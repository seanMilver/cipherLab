// Screen 4 · Report & compare (FR-08, FR-09).
// Shows one saved experiment (GET /api/experiment), optionally next to a second one, with the
// facts needed to trust and repeat it: which build ran, its NIST result, the image and versions.
import { useEffect, useMemo, useState } from "react";
import { getJSON } from "../api.js";

// ---------------------------------------------------------------- labels --

export function implementationLabel(impl) {
  if (!impl) return "";
  if (impl.engine?.startsWith("cipherlab-interpreter")) return "Our spec · interpreter";
  if (impl.name?.startsWith("cipherlab")) return "Our spec · fast engine";
  return impl.name === "openssl" ? "OpenSSL" : impl.name;
}

const shortDate = (iso) => (iso ? iso.slice(0, 16).replace("T", " ") : "");
const experimentLabel = (e) =>
  `${e.condition} · ${implementationLabel(e.implementation)} · ${shortDate(e.started)}`;

// ---------------------------------------------------------------- metrics --
// Each row is one number taken from a report. "better" says which direction is an improvement.

const times = (report) => report.summary.times_ms;
const stat = (key, which) => (report) => times(report)[key]?.[which];
const computing = (report) => {
  const parts = ["keygen wall", "encaps wall", "decaps wall"].map((k) => times(report)[k]?.median);
  return parts.every((v) => v !== undefined) ? parts.reduce((a, b) => a + b, 0) : undefined;
};

const METRICS = [
  { name: "KeyGen · wall time (median)", unit: "ms", get: stat("keygen wall", "median"), better: "lower" },
  { name: "Encaps · wall time (median)", unit: "ms", get: stat("encaps wall", "median"), better: "lower" },
  { name: "Decaps · wall time (median)", unit: "ms", get: stat("decaps wall", "median"), better: "lower" },
  { name: "Decaps · CPU time (median)", unit: "ms", get: stat("decaps cpu", "median"), better: "lower", cpu: true },
  { name: "Computing, all three operations (sum of medians)", unit: "ms", get: computing, better: "lower" },
  { name: "Network and set-up (median)", unit: "ms", get: stat("other wall", "median"), better: "lower" },
  { name: "Network and set-up (p95)", unit: "ms", get: stat("other wall", "p95"), better: "lower" },
  { name: "Full exchange (median)", unit: "ms", get: stat("total wall", "median"), better: "lower" },
  { name: "Full exchange (p95)", unit: "ms", get: stat("total wall", "p95"), better: "lower" },
  { name: "Success rate", unit: "%", get: (r) => r.summary.success_rate * 100, better: "higher" },
  { name: "Bytes client → server", unit: "B", get: (r) => r.summary.bytes?.["client -> server"], better: "lower" },
  { name: "Bytes server → client", unit: "B", get: (r) => r.summary.bytes?.["server -> client"], better: "lower" },
];

function format(value, unit) {
  if (value === undefined || value === null || Number.isNaN(value)) return "—";
  if (unit === "B") return Math.round(value).toLocaleString("en-US");
  if (unit === "%") return value.toFixed(1);
  return value >= 100 ? value.toFixed(0) : value.toFixed(1);
}

function change(a, b) {
  if (a === undefined || b === undefined || a === null || b === null || a === 0) return null;
  return ((b - a) / a) * 100;
}

const cpuIsCoarse = (report) => (report.setup.cpu_clock_step_ms ?? 0) > 1;
// CPU time is measured for our Python process only; OpenSSL works in a separate program.
const cpuMisses = (report) => report.implementation.name === "openssl";
const cpuNote = (report) =>
  cpuMisses(report) ? "CPU time leaves out the separate openssl program, so it is not meaningful here"
    : cpuIsCoarse(report) ? "CPU clock too coarse on this computer for times this short" : null;

// What a reader must keep in mind about these numbers.
function caveats(report) {
  const notes = [];
  const impl = report.implementation;
  if (impl.name?.startsWith("cipherlab")) notes.push("Times include the execution engine's overhead (Python)");
  if (impl.name === "openssl") notes.push("Times include starting the openssl program for each operation");
  if (cpuMisses(report)) notes.push("CPU times leave out the openssl program");
  if (cpuIsCoarse(report)) notes.push(`CPU times are coarse: the clock steps every ${report.setup.cpu_clock_step_ms.toFixed(1)} ms`);
  if (report.setup.memory) notes.push("Memory was tracked, which slows Python down");
  return notes;
}

// ---------------------------------------------------------------- export --

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  a.click();
  URL.revokeObjectURL(url);
}

function exportCSV(report, other) {
  const quote = (s) => `"${String(s).replaceAll('"', '""')}"`;
  const header = other ? ["metric", "unit", `compared with: ${other.id}`, `this experiment: ${report.id}`, "change %"]
    : ["metric", "unit", report.id];
  const rows = METRICS.map((m) => {
    const a = m.get(report);
    if (!other) return [m.name, m.unit, a ?? ""];
    const b = m.get(other);
    const c = change(b, a);
    return [m.name, m.unit, b ?? "", a ?? "", c === null ? "" : c.toFixed(2)];
  });
  const text = [header, ...rows].map((r) => r.map(quote).join(",")).join("\n");
  download(`${report.id.replaceAll("/", "_")}${other ? "_vs_" + other.id.replaceAll("/", "_") : ""}.csv`, text, "text/csv");
}

// ---------------------------------------------------------------- screen --

export default function Report() {
  const [list, setList] = useState(null);
  const [chosenId, setChosenId] = useState(null);
  const [otherId, setOtherId] = useState("");
  const [report, setReport] = useState(null);
  const [other, setOther] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    // Screen 3 opens its result here with #4?id=...&compare=...
    const asked = new URLSearchParams(window.location.hash.split("?")[1] || "");
    getJSON("/api/experiments").then((items) => {
      setList(items);
      const has = (id) => id && items.some((e) => e.id === id);
      if (has(asked.get("id"))) setChosenId(asked.get("id"));
      else if (items.length) setChosenId(items[0].id);
      if (has(asked.get("compare"))) setOtherId(asked.get("compare"));
    }, (e) => setError(e.message));
  }, []);

  useEffect(() => {
    if (!chosenId) return;
    setError(null);
    getJSON(`/api/experiment?id=${encodeURIComponent(chosenId)}`).then(setReport, (e) => setError(e.message));
  }, [chosenId]);

  useEffect(() => {
    if (!otherId) { setOther(null); return; }
    getJSON(`/api/experiment?id=${encodeURIComponent(otherId)}`).then(setOther, (e) => setError(e.message));
  }, [otherId]);

  // Group the saved experiments by the run (folder) they belong to.
  const groups = useMemo(() => {
    const byFolder = new Map();
    for (const e of list || []) {
      if (!byFolder.has(e.folder)) byFolder.set(e.folder, []);
      byFolder.get(e.folder).push(e);
    }
    return [...byFolder.entries()];
  }, [list]);

  if (list && list.length === 0) {
    return (
      <div className="card" style={{ flex: 1 }}>
        <h3>REPORT &amp; COMPARE</h3>
        <div className="content">
          <p>No saved experiments yet.</p>
          <p className="note">Run one on screen 3, or from the command line: <code>cipherlab netem --backend dsl</code> or <code>cipherlab demo</code>.</p>
        </div>
      </div>
    );
  }

  const options = (exclude) => groups.map(([folder, items]) => (
    <optgroup key={folder} label={folder}>
      {items.filter((e) => e.id !== exclude).map((e) => <option key={e.id} value={e.id}>{experimentLabel(e)}</option>)}
    </optgroup>
  ));

  const comparing = report && other;
  return (
    <div className="screen-col">
      <div className="card controls">
        <label className="field" style={{ flex: 3 }}>Experiment
          <select className="input" value={chosenId || ""} onChange={(e) => setChosenId(e.target.value)}>
            {options(null)}
          </select>
        </label>
        <label className="field" style={{ flex: 3 }}>Compare with
          <select className="input" value={otherId} onChange={(e) => setOtherId(e.target.value)}>
            <option value="">Nothing (show one experiment)</option>
            {options(chosenId)}
          </select>
        </label>
        <button className="btn sec run" disabled={!report} onClick={() => exportCSV(report, other)}>Export CSV</button>
        <a className={`btn run ${report ? "" : "off"}`}
           href={report ? `/api/experiment/file?id=${encodeURIComponent(report.id)}` : undefined}>Export JSON</a>
      </div>

      {error && <div className="err">{error}</div>}

      {report && (
        <>
          <div className="title-row">
            <h2>Experiment report · {report.condition} · {implementationLabel(report.implementation)}</h2>
            {[...new Set([...caveats(report), ...(other ? caveats(other) : [])])].map((c) =>
              <span key={c} className="chip c-amb">{c}</span>)}
            {!report.condition_details.docker && <span className="chip c-mut">Run on this computer, no Docker</span>}
          </div>

          <Kpis report={report} />

          <div className="split">
            <div className="card" style={{ flex: 1.7 }}>
              <h3>
                {comparing ? "OPERATION AND CONNECTION TIMES, COMPARED" : "OPERATION AND CONNECTION TIMES"}
                <span className="sp"></span>
                <span className="note">{report.trials} trials · {report.setup.warmup} warm-up left out</span>
              </h3>
              <div className="scroll">
                <MetricsTable report={report} other={other} />
              </div>
              {comparing && <div className="cardfoot note">{comparisonSentence(report, other)}</div>}
            </div>
            <Traceability report={report} />
          </div>
        </>
      )}
    </div>
  );
}

function Kpis({ report }) {
  const t = times(report);
  const s = report.summary;
  const memory = s.peak_memory_kib
    ? Math.max(...Object.values(s.peak_memory_kib).map((m) => m.max))
    : null;
  const bytes = s.bytes || {};
  const sent = (bytes["client -> server"] ?? 0) + (bytes["server -> client"] ?? 0);
  return (
    <div className="kpis">
      <div className="kpi">
        <div className="l">Full exchange time (median)</div>
        <div className="v">{format(t["total wall"]?.median, "ms")} <small>ms</small></div>
        <div className="s">p95: {format(t["total wall"]?.p95, "ms")} ms · {report.trials} trials</div>
      </div>
      <div className="kpi">
        <div className="l">Success rate</div>
        <div className="v">{format(s.success_rate * 100, "%")} <small>%</small></div>
        <div className="s">{s.status.completed ?? 0} completed · {s.status.failed ?? 0} failed · {s.status["timed out"] ?? 0} timed out</div>
      </div>
      <div className="kpi">
        <div className="l">Bytes sent per exchange</div>
        <div className="v">{format(sent, "B")} <small>B</small></div>
        <div className="s">client → server {format(bytes["client -> server"], "B")} · server → client {format(bytes["server -> client"], "B")}</div>
      </div>
      {memory !== null ? (
        <div className="kpi">
          <div className="l">Peak memory (Python allocations)</div>
          <div className="v">{format(memory, "ms")} <small>KiB</small></div>
          <div className="s">largest of the three operations</div>
        </div>
      ) : (
        <div className="kpi">
          <div className="l">Network and set-up (median)</div>
          <div className="v">{format(t["other wall"]?.median, "ms")} <small>ms</small></div>
          <div className="s">the exchange minus its three operations · p95 {format(t["other wall"]?.p95, "ms")} ms</div>
        </div>
      )}
    </div>
  );
}

// With a comparison: the other experiment first (what you compare against), then this one,
// and the change from the first to the second, as in "Spec v3 · Spec v4 · Change".
function MetricsTable({ report, other }) {
  const cpuWarning = cpuNote(report) || (other && cpuNote(other));
  const heading = (r, role) => (
    <span title={r.id}>{role} · {r.condition}<br /><small>{implementationLabel(r.implementation)}</small></span>);
  return (
    <table className="metrics">
      <thead>
        <tr>
          <th>Metric</th><th>Unit</th>
          {other && <th>{heading(other, "Compared with")}</th>}
          <th>{other ? heading(report, "This experiment") : "Value"}</th>
          {other && <th>Change</th>}
        </tr>
      </thead>
      <tbody>
        {METRICS.map((m) => {
          const a = m.get(report);
          const b = other ? m.get(other) : undefined;
          const c = other ? change(b, a) : null;
          const good = c !== null && Math.abs(c) >= 0.05 && (m.better === "lower" ? c < 0 : c > 0);
          const bad = c !== null && Math.abs(c) >= 0.05 && !good;
          const dim = m.cpu && cpuWarning;
          return (
            <tr key={m.name} className={dim ? "dim" : ""} title={dim ? cpuWarning : undefined}>
              <td>{m.name}{dim && <span className="note"> · {cpuWarning}</span>}</td>
              <td>{m.unit}</td>
              {other && <td className="num">{format(b, m.unit)}</td>}
              <td className="num">{format(a, m.unit)}</td>
              {other && <td className={`num ${good ? "delta-dn" : bad ? "delta-up" : ""}`}>
                {c === null ? "—" : c > 200 ? `×${(a / b).toFixed(a / b >= 10 ? 0 : 1)}`
                  : `${c > 0 ? "+" : c < 0 ? "−" : ""}${Math.abs(c).toFixed(1)}%`}</td>}
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

// The point the literature review makes (Rios & Montenegro, 2026): a change in the operations
// does not show up one-to-one in the connection time.
function comparisonSentence(report, other) {
  const c = change(computing(other), computing(report));
  const t = change(stat("total wall", "median")(other), stat("total wall", "median")(report));
  if (c === null || t === null) return "";
  const word = (x) => x > 200 ? `×${(1 + x / 100).toFixed(x >= 900 ? 0 : 1)}`
    : `${x > 0 ? "+" : x < 0 ? "−" : ""}${Math.abs(x).toFixed(1)}%`;
  return `Compared with the other experiment, computing changed by ${word(c)} and the full exchange by ` +
    `${word(t)} (medians). The rest of an exchange is network delay, resending and connection set-up.`;
}

function Traceability({ report }) {
  const impl = report.implementation;
  const conf = report.conformance;
  const [copied, setCopied] = useState(false);
  const rows = [
    ["Implementation", `${implementationLabel(impl)} (${impl.name})`],
    ["Build", <code>{impl.version}</code>],
    ["Engine", impl.engine || "—"],
    ["Spec source", impl.source ? <code>{impl.source}</code> : "—"],
    ["Reference tests", conf
      ? <><span className={`chip ${conf.counts.failed ? "c-bad" : "c-ok"}`}>
          {conf.counts.match} match · {conf.counts["behaviour passed"] || 0} behaviour · {conf.counts.failed} failed</span>
          {conf.counts["not tested"] > 0 && <span className="note"> · {conf.counts["not tested"]} not tested</span>}
          <span className="note"> · {shortDate(conf.started)}</span></>
      : <span className="note">no saved NIST run of this build and engine (run screen 2)</span>],
    ["Network condition", report.condition_details.docker
      ? <><code>{report.condition_details.netem_each_direction}</code> <span className="note">each direction</span></>
      : "none (this computer)"],
    ["Docker image", report.docker ? <code title={report.docker.image_id}>{report.docker.image_id?.slice(0, 19)}…</code> : "—"],
    ["Software", report.docker ? report.docker.versions.join(" · ") : `Python ${report.setup.python}`],
    ["Platform", report.setup.platform],
    ["Randomness", report.setup.randomness],
    ["Timing method", <code>perf_counter_ns, process_time_ns</code>],
    ["Started", shortDate(report.started)],
    ["Saved in", <code>benchmark_results/{report.id}.json</code>],
  ];
  return (
    <div className="card" style={{ flex: 1, minWidth: 0 }}>
      <h3>TRACEABILITY &amp; REPRODUCTION</h3>
      <div className="scroll">
        <table className="meta"><tbody>
          {rows.map(([k, v]) => <tr key={k}><td>{k}</td><td>{v}</td></tr>)}
        </tbody></table>
      </div>
      <div className="cardfoot">
        <div className="note" style={{ marginBottom: 6 }}>Reproduce this experiment (in the repository folder):</div>
        <div className="command">
          <code>{report.reproduce}</code>
          <button className="btn sec" onClick={() => navigator.clipboard.writeText(report.reproduce).then(() => setCopied(true))}>
            {copied ? "Copied" : "Copy"}</button>
        </div>
        <div className="note" style={{ marginTop: 6 }}>The report contains no private keys, shared secrets or randomness values.</div>
      </div>
    </div>
  );
}
