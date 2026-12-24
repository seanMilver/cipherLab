// Screen 4 · Results · Deep dive (FR-08, FR-09): one experiment, or a few side by side.
// The first experiment chosen is the reference: every change is measured from it.
// Everything here is read from the saved reports (GET /api/experiment), trial by trial.
import { useEffect, useMemo, useState } from "react";
import { getJSON } from "../api.js";
import { Cumulative, Distribution, Legend, PARTS, SERIES, StackedBars, Timeline, fmtMs, quantile } from "../charts.jsx";
import {
  METRICS, MEASURES, byFolder, caveats, change, changeText, comparisonSentence, cpuNote, csv, download,
  experimentLabel, format, implementationLabel, shortDate, shortLabel,
} from "../reportData.js";

export const MAX_EXPERIMENTS = SERIES.length;

export default function DeepDive({ list, ids, setIds }) {
  const [reports, setReports] = useState({});
  const [slots, setSlots] = useState({});   // experiment id -> colour slot, kept while it stays chosen
  const [measure, setMeasure] = useState("total");
  const [log, setLog] = useState(false);
  const [share, setShare] = useState(false);
  const [error, setError] = useState(null);

  // Colour follows the experiment: a new one takes the first free slot, the others keep theirs.
  useEffect(() => {
    setSlots((old) => {
      const next = {};
      for (const id of ids) if (old[id] !== undefined) next[id] = old[id];
      for (const id of ids) if (next[id] === undefined) {
        const used = new Set(Object.values(next));
        next[id] = [...SERIES.keys()].find((k) => !used.has(k));
      }
      return next;
    });
    for (const id of ids) if (!reports[id]) {
      getJSON(`/api/experiment?id=${encodeURIComponent(id)}`)
        .then((r) => setReports((old) => ({ ...old, [id]: r })), (e) => setError(e.message));
    }
  }, [ids]);   // eslint-disable-line react-hooks/exhaustive-deps

  const chosen = ids.map((id) => reports[id]).filter(Boolean);
  const color = (id) => SERIES[slots[id] ?? 0];
  const reference = chosen[0];
  const ready = chosen.length === ids.length && chosen.length > 0;

  // Long range (e.g. 5 ms next to 1,500 ms): suggest the log scale.
  const series = useMemo(() => chosen.map((r) => {
    const rows = r.trial_rows.filter((t) => t[measure] !== null && t[measure] !== undefined);
    return { key: r.id, label: shortLabel(r), color: color(r.id), values: rows.map((t) => t[measure]), trials: rows.map((t) => t.trial) };
  }), [chosen.map((r) => r.id).join(), measure, slots]);   // eslint-disable-line react-hooks/exhaustive-deps
  const flat = series.flatMap((s) => s.values);
  const wide = flat.length && Math.max(...flat) / Math.max(1e-3, Math.min(...flat)) > 30;

  const add = (id) => id && ids.length < MAX_EXPERIMENTS && !ids.includes(id) && setIds([...ids, id]);
  const remove = (id) => setIds(ids.filter((x) => x !== id));
  const makeReference = (id) => setIds([id, ...ids.filter((x) => x !== id)]);
  const measureName = MEASURES.find((m) => m.key === measure).name;

  return (
    <div className="screen-col long">
      <div className="card controls wrap">
        <div className="field" style={{ flex: 4 }}>Experiments <span className="note">(the ★ one is the reference: changes are measured from it)</span>
          <div className="picked">
            {ids.map((id, i) => {
              const e = reports[id] || list.find((x) => x.id === id);
              return (
                <span key={id} className={`pick ${i === 0 ? "ref" : ""}`} title={id}>
                  <i className="sw" style={{ background: color(id) }} />
                  <button className="star" title={i === 0 ? "the reference" : "make this the reference"}
                          onClick={() => makeReference(id)}>{i === 0 ? "★" : "☆"}</button>
                  {e ? experimentLabel(e) : id}
                  <a className="json" href={`/api/experiment/file?id=${encodeURIComponent(id)}`} title="the saved report, with every trial">JSON</a>
                  {ids.length > 1 && <button className="x" title="remove" onClick={() => remove(id)}>×</button>}
                </span>
              );
            })}
            {ids.length < MAX_EXPERIMENTS && (
              <select className="input add" value="" onChange={(e) => add(e.target.value)}>
                <option value="">+ Add an experiment to compare…</option>
                {byFolder(list).map(([folder, items]) => (
                  <optgroup key={folder} label={folder}>
                    {items.filter((e) => !ids.includes(e.id)).map((e) => <option key={e.id} value={e.id}>{experimentLabel(e)}</option>)}
                  </optgroup>
                ))}
              </select>
            )}
          </div>
        </div>
        <label className="field" style={{ flex: "none", width: 170 }}>Charts show
          <select className="input" value={measure} onChange={(e) => setMeasure(e.target.value)}>
            {MEASURES.map((m) => <option key={m.key} value={m.key}>{m.name}</option>)}
          </select>
        </label>
        <div className="field" style={{ flex: "none" }}>Scale
          <div className="seg">
            <button className={!log ? "on" : ""} onClick={() => setLog(false)}>Linear</button>
            <button className={log ? "on" : ""} onClick={() => setLog(true)}>Log</button>
          </div>
        </div>
        <button className="btn sec run" disabled={!ready} onClick={() => exportCSV(chosen)}>Export CSV</button>
      </div>

      {error && <div className="err">{error}</div>}
      {!ready && !error && <div className="info">Loading…</div>}

      {ready && <>
        <div className="title-row">
          <h2>{chosen.length === 1 ? `Experiment · ${reference.condition} · ${implementationLabel(reference.implementation)}`
            : `${chosen.length} experiments compared with ${reference.condition} · ${implementationLabel(reference.implementation)}`}</h2>
          {[...new Set(chosen.flatMap(caveats))].map((c) => <span key={c} className="chip c-amb">{c}</span>)}
          {chosen.some((r) => !r.condition_details.docker) && <span className="chip c-mut">Some ran on this computer, without Docker</span>}
        </div>

        {chosen.length === 1 && <Kpis report={reference} />}

        <div className="card">
          <h3>NUMBERS{chosen.length > 1 && " · CHANGE FROM THE REFERENCE (★)"}<span className="sp"></span>
            <span className="note">medians and percentiles over the measured trials · warm-up left out</span></h3>
          <div className="scroll-x"><MetricsTable chosen={chosen} color={color} /></div>
          {chosen.length > 1 && <div className="cardfoot note">
            {chosen.slice(1).map((r) => <div key={r.id}><i className="sw" style={{ background: color(r.id) }} />{shortLabel(r)}: {comparisonSentence(reference, r)}</div>)}
            The rest of an exchange is network delay, resending and connection set-up.
          </div>}
        </div>

        {wide && !log && <div className="info">The {measureName.toLowerCase()} times range from {fmtMs(Math.min(...flat))} to {fmtMs(Math.max(...flat))} ms.
          The <button className="linklike" onClick={() => setLog(true)}>log scale</button> shows the small ones better.</div>}

        <div className="grid2">
          <ChartCard title={`DISTRIBUTION · ${measureName.toUpperCase()}`}
                     note="each dot is one trial · box: the middle half · line: median · dashed: p95">
            <Distribution series={series} log={log} />
          </ChartCard>
          <ChartCard title={`CUMULATIVE · ${measureName.toUpperCase()}`}
                     note="share of trials finished by each time · further left is faster"
                     legend={chosen.length > 1 && series}>
            <Cumulative series={series} log={log} />
          </ChartCard>
          <ChartCard title={`TRIAL BY TRIAL · ${measureName.toUpperCase()}`}
                     note="in the order they ran · look for drift and single slow trials"
                     legend={chosen.length > 1 && series}>
            <Timeline series={series} log={log} />
          </ChartCard>
          <ChartCard title="WHERE THE TIME GOES (MEDIANS)"
                     note={share ? "share of the exchange" : "milliseconds; the parts are medians, so they add up to about the median exchange"}
                     legend={PARTS.map((p) => ({ label: p.name, color: p.color }))}
                     extra={<div className="seg small">
                       <button className={!share ? "on" : ""} onClick={() => setShare(false)}>ms</button>
                       <button className={share ? "on" : ""} onClick={() => setShare(true)}>share</button></div>}>
            <StackedBars share={share} rows={chosen.map((r) => ({
              key: r.id, label: shortLabel(r),
              values: Object.fromEntries(PARTS.map((p) => [p.key, median(r.trial_rows.map((t) => t[p.key]))])),
            }))} />
          </ChartCard>
        </div>

        <div className="split" style={{ minHeight: 420 }}>
          <Trials chosen={chosen} color={color} />
          <Traceability chosen={chosen} color={color} />
        </div>
      </>}
    </div>
  );
}

const median = (values) => quantile(values.filter((v) => v !== null && v !== undefined).sort((a, b) => a - b), 0.5);

function ChartCard({ title, note, legend, extra, children }) {
  return (
    <div className="card chart-card">
      <h3>{title}<span className="sp"></span>{extra}</h3>
      <div className="chart-body">
        {legend && <Legend items={legend.map((s) => ({ label: s.label, color: s.color }))} />}
        {children}
        <div className="note">{note}</div>
      </div>
    </div>
  );
}

function Kpis({ report }) {
  const t = report.summary.times_ms;
  const s = report.summary;
  const bytes = s.bytes || {};
  const sent = (bytes["client -> server"] ?? 0) + (bytes["server -> client"] ?? 0);
  const net = t["other wall"]?.median, total = t["total wall"]?.median;
  return (
    <div className="kpis">
      <div className="kpi"><div className="l">Full exchange time (median)</div>
        <div className="v">{format(total, "ms")} <small>ms</small></div>
        <div className="s">p95: {format(t["total wall"]?.p95, "ms")} ms · {report.trials} trials</div></div>
      <div className="kpi"><div className="l">Success rate</div>
        <div className="v">{format(s.success_rate * 100, "%")} <small>%</small></div>
        <div className="s">{s.status.completed ?? 0} completed · {s.status.failed ?? 0} failed · {s.status["timed out"] ?? 0} timed out</div></div>
      <div className="kpi"><div className="l">Bytes sent per exchange</div>
        <div className="v">{format(sent, "B")} <small>B</small></div>
        <div className="s">client → server {format(bytes["client -> server"], "B")} · server → client {format(bytes["server -> client"], "B")}</div></div>
      <div className="kpi"><div className="l">Network and set-up (median)</div>
        <div className="v">{format(net, "ms")} <small>ms</small></div>
        <div className="s">{total ? `${((100 * net) / total).toFixed(0)}% of the exchange` : ""} · p95 {format(t["other wall"]?.p95, "ms")} ms</div></div>
    </div>
  );
}

// One column per experiment; from the second on, each value comes with its change from the reference.
function MetricsTable({ chosen, color }) {
  const [reference] = chosen;
  const cpuWarning = chosen.map(cpuNote).find(Boolean);
  return (
    <table className="metrics">
      <thead>
        <tr>
          <th>Metric</th><th>Unit</th>
          {chosen.map((r, i) => (
            <th key={r.id} className="num" title={r.id}>
              <i className="sw" style={{ background: color(r.id) }} />{i === 0 ? "★ " : ""}{r.condition}
              <br /><small>{implementationLabel(r.implementation)} · {shortDate(r.started).slice(5)}</small>
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {METRICS.map((m) => {
          const a = m.get(reference);
          const dim = m.cpu && cpuWarning;
          return (
            <tr key={m.name} className={dim ? "dim" : ""} title={dim ? cpuWarning : undefined}>
              <td>{m.name}{dim && <span className="note"> · {cpuWarning}</span>}</td>
              <td>{m.unit}</td>
              {chosen.map((r, i) => {
                const b = m.get(r);
                const c = i > 0 ? change(a, b) : null;
                const meaningful = c !== null && Math.abs(c) >= 0.05 && m.better !== "none";
                const good = meaningful && (m.better === "lower" ? c < 0 : c > 0);
                return (
                  <td key={r.id} className="num">{format(b, m.unit)}
                    {i > 0 && m.unit !== "B" && <small className={`chg ${meaningful ? (good ? "delta-dn" : "delta-up") : ""}`}>
                      {" "}{m.unit === "%" && c !== null ? `${b - a >= 0 ? "+" : "−"}${Math.abs(b - a).toFixed(1)} pt` : changeText(c, a, b)}</small>}
                  </td>
                );
              })}
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

// The raw numbers of every measured trial, sortable; the slowest 5% of the measure are marked.
function Trials({ chosen, color }) {
  const [which, setWhich] = useState(chosen[0].id);
  const [sort, setSort] = useState({ key: "trial", down: false });
  const report = chosen.find((r) => r.id === which) || chosen[0];
  const rows = [...report.trial_rows].sort((a, b) => {
    const d = (a[sort.key] ?? -1) - (b[sort.key] ?? -1);
    return sort.down ? -d : d;
  });
  const totals = report.trial_rows.map((t) => t.total).filter((v) => v !== null).sort((a, b) => a - b);
  const p95 = quantile(totals, 0.95);
  const columns = [["trial", "Trial"], ["keygen", "KeyGen"], ["encaps", "Encaps"], ["decaps", "Decaps"], ["network", "Network & set-up"], ["total", "Full exchange"]];
  const head = (key, label) => (
    <th key={key} className="num sortable" onClick={() => setSort({ key, down: sort.key === key ? !sort.down : key !== "trial" })}>
      {label}{sort.key === key ? (sort.down ? " ▼" : " ▲") : ""}
    </th>
  );
  const exportTrials = () => download(`${report.id.replaceAll("/", "_")}_trials.csv`,
    csv([["trial", "status", "keygen ms", "encaps ms", "decaps ms", "network and set-up ms", "full exchange ms"],
      ...report.trial_rows.map((t) => [t.trial, t.status, t.keygen, t.encaps, t.decaps, t.network, t.total])]), "text/csv");
  return (
    <div className="card" style={{ flex: 1.3, minWidth: 0 }}>
      <h3>TRIALS<span className="sp"></span>
        {chosen.length > 1 && <select className="input slim" value={report.id} onChange={(e) => setWhich(e.target.value)}>
          {chosen.map((r) => <option key={r.id} value={r.id}>{shortLabel(r)}</option>)}</select>}
        <button className="btn sec slim" onClick={exportTrials}>CSV</button></h3>
      <div className="scroll">
        <table className="metrics trials">
          <thead><tr>{columns.map(([k, l]) => head(k, l))}<th>Status</th></tr></thead>
          <tbody>
            {rows.map((t) => {
              const slow = t.total !== null && t.total >= p95 && totals.length >= 10;
              return (
                <tr key={t.trial} className={t.status !== "completed" ? "bad" : slow ? "slow" : ""}>
                  {columns.map(([k]) => <td key={k} className="num">{k === "trial" ? t.trial : fmtMs(t[k])}</td>)}
                  <td>{t.status}{slow && <span className="chip c-amb small">slowest 5%</span>}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <div className="cardfoot note"><i className="sw" style={{ background: color(report.id) }} />{experimentLabel(report)} · {rows.length} measured trials · times in ms</div>
    </div>
  );
}

// Which build, engine, NIST run, network setting and image each experiment used.
// With several experiments, the rows where they differ are marked: those can explain the numbers.
function Traceability({ chosen, color }) {
  const [copied, setCopied] = useState(null);
  const conf = (r) => r.conformance
    ? `${r.conformance.counts.match} match · ${r.conformance.counts["behaviour passed"] || 0} behaviour · ${r.conformance.counts.failed} failed`
      + (r.conformance.counts["not tested"] ? ` · ${r.conformance.counts["not tested"]} not tested` : "")
    : "no saved NIST run of this build";
  const rows = [
    ["Implementation", (r) => `${implementationLabel(r.implementation)} (${r.implementation.name})`],
    ["Build", (r) => r.implementation.version, true],
    ["Engine", (r) => r.implementation.engine || "—"],
    ["Spec source", (r) => r.implementation.source || "—", true],
    ["Reference tests (NIST)", conf],
    ["Network condition", (r) => r.condition],
    ["netem, each direction", (r) => (r.condition_details.docker ? r.condition_details.netem_each_direction : "none (this computer)"), true],
    ["Docker image", (r) => (r.docker?.image_id ? r.docker.image_id.slice(0, 19) + "…" : "—"), true],
    ["Software", (r) => (r.docker ? r.docker.versions.join(" · ") : `Python ${r.setup.python}`)],
    ["Platform", (r) => r.setup.platform],
    ["Trials · warm-up", (r) => `${r.trials} · ${r.setup.warmup}`],
    ["Timeout per message", (r) => `${r.setup.timeout_s} s`],
    ["Randomness", (r) => r.setup.randomness],
    ["Started", (r) => shortDate(r.started)],
    ["Saved in", (r) => `benchmark_results/${r.id}.json`, true],
  ];
  const several = chosen.length > 1;
  const differs = (get) => several && new Set(chosen.map(get)).size > 1;
  const differing = rows.filter(([, get]) => differs(get)).map(([k]) => k);
  return (
    <div className="card" style={{ flex: 1, minWidth: 0 }}>
      <h3>TRACEABILITY &amp; REPRODUCTION</h3>
      <div className="scroll">
        {several && <div className="info" style={{ margin: 10 }}>
          They differ in: <b>{differing.filter((k) => !["Started", "Saved in"].includes(k)).join(", ") || "nothing but the time they ran"}</b>.
        </div>}
        <table className="meta"><tbody>
          {several && <tr><td></td>{chosen.map((r, i) => <td key={r.id}><i className="sw" style={{ background: color(r.id) }} />{i === 0 ? "★ reference" : `#${i + 1}`}</td>)}</tr>}
          {rows.map(([k, get, mono]) => (
            <tr key={k} className={differs(get) && !["Started", "Saved in"].includes(k) ? "differs" : ""}>
              <td>{k}</td>
              {chosen.map((r) => <td key={r.id}>{mono ? <code>{get(r)}</code> : get(r)}</td>)}
            </tr>
          ))}
          <tr><td>Reproduce</td>{chosen.map((r) => (
            <td key={r.id}><div className="command"><code>{r.reproduce}</code>
              <button className="btn sec slim" onClick={() => navigator.clipboard.writeText(r.reproduce).then(() => setCopied(r.id))}>
                {copied === r.id ? "Copied" : "Copy"}</button></div></td>))}</tr>
        </tbody></table>
      </div>
      <div className="cardfoot note">Run the command in the repository folder to repeat an experiment. Reports contain no private keys, shared secrets or randomness values.</div>
    </div>
  );
}

function exportCSV(chosen) {
  const [reference] = chosen;
  const header = ["metric", "unit", ...chosen.flatMap((r, i) => (i === 0 ? [`reference: ${r.id}`] : [r.id, `change % from reference`]))];
  const rows = METRICS.map((m) => {
    const a = m.get(reference);
    return [m.name, m.unit, ...chosen.flatMap((r, i) => {
      if (i === 0) return [a];
      const c = change(a, m.get(r));
      return [m.get(r), c === null ? "" : c.toFixed(2)];
    })];
  });
  download(`${chosen.map((r) => r.id.replaceAll("/", "_")).join("_vs_")}.csv`.slice(0, 180), csv([header, ...rows]), "text/csv");
}
