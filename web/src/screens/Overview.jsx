// Screen 4 · Results · Overview: every saved experiment at once, to see where the differences
// are and choose what to look into. Read from the list of saved experiments (GET /api/experiments).
// Clicking a mark or a row opens it in the deep dive; ticking rows compares them there.
import { useMemo, useState } from "react";
import { DotRange, Legend, Matrix, SERIES, StackedBars, fmtMs } from "../charts.jsx";
import { IMPLEMENTATION_SLOT, implementationLabel, shortDate } from "../reportData.js";
import { MAX_EXPERIMENTS } from "./DeepDive.jsx";

const MEASURES = [
  { key: "total", name: "Full exchange", median: (e) => e.total_median_ms, p95: (e) => e.medians_ms.total_p95 },
  { key: "network", name: "Network & set-up", median: (e) => e.medians_ms.network, p95: (e) => e.medians_ms.network_p95 },
  { key: "computing", name: "Computing (three operations)", median: (e) => e.medians_ms.computing, p95: () => undefined },
];

const implColor = (e) => SERIES[IMPLEMENTATION_SLOT[e.backend] ?? 3];
const implName = (e) => implementationLabel(e.implementation);
// Short enough to fit beside a chart row: "fast engine · 12-24 08:45".
const implShort = (e) => implName(e).replace("Our spec · ", "");
// Baseline first, then the conditions in order of their median exchange.
const conditionOrder = (list) => {
  const med = {};
  for (const e of list) med[e.condition] = Math.min(med[e.condition] ?? Infinity, e.total_median_ms ?? Infinity);
  return Object.keys(med).sort((a, b) => (a === "baseline" ? -1 : b === "baseline" ? 1 : med[a] - med[b]));
};

export default function Overview({ list, openDeepDive }) {
  const backends = [...new Set(list.map((e) => e.backend))];
  const conditions = conditionOrder(list);
  const [hiddenBackends, setHiddenBackends] = useState(new Set());
  const [hiddenConditions, setHiddenConditions] = useState(new Set());
  const [latestOnly, setLatestOnly] = useState(false);
  const [measureKey, setMeasureKey] = useState("total");
  const [log, setLog] = useState(true);
  const [share, setShare] = useState(true);
  const [ticked, setTicked] = useState([]);
  const [sort, setSort] = useState({ key: "condition", down: false });
  const measure = MEASURES.find((m) => m.key === measureKey);

  const toggle = (set, setter, value) => {
    const next = new Set(set);
    next.has(value) ? next.delete(value) : next.add(value);
    setter(next);
  };

  // The latest experiment of each (condition, implementation): list is newest first.
  const latest = useMemo(() => {
    const seen = new Map();
    for (const e of list) { const k = `${e.condition}|${e.backend}`; if (!seen.has(k)) seen.set(k, { e, count: 0 }); seen.get(k).count++; }
    return seen;
  }, [list]);

  const shown = list.filter((e) => !hiddenBackends.has(e.backend) && !hiddenConditions.has(e.condition)
    && (!latestOnly || latest.get(`${e.condition}|${e.backend}`).e.id === e.id));

  const label = (e) => `${implShort(e)} · ${shortDate(e.started).slice(5)}`;
  const groups = conditions.filter((c) => shown.some((e) => e.condition === c)).map((c) => {
    const items = shown.filter((e) => e.condition === c);
    return {
      name: c, netem: items[0].netem === "none" ? (items[0].docker ? "no impairment" : "this computer") : items[0].netem,
      rows: items.map((e) => ({ id: e.id, backend: e.backend, label: label(e), median: measure.median(e), p95: measure.p95(e), trials: e.trials })),
    };
  });

  const trials = shown.reduce((a, e) => a + (e.trials || 0), 0);
  const medians = shown.map((e) => ({ e, v: measure.median(e) })).filter((x) => x.v !== undefined && x.v !== null);
  const fastest = medians.reduce((a, b) => (!a || b.v < a.v ? b : a), null);
  const slowest = medians.reduce((a, b) => (!a || b.v > a.v ? b : a), null);
  const unstable = shown.filter((e) => e.medians_ms.total_p95 / e.total_median_ms > 1.5);
  const failing = shown.filter((e) => e.success_rate < 1);

  const tick = (id) => setTicked((t) => (t.includes(id) ? t.filter((x) => x !== id)
    : t.length < MAX_EXPERIMENTS ? [...t, id] : t));

  const columns = [
    ["condition", "Network condition", (e) => conditions.indexOf(e.condition)],
    ["implementation", "Implementation", (e) => implName(e)],
    ["started", "Started", (e) => e.started],
    ["trials", "Trials", (e) => e.trials],
    ["success", "Success", (e) => e.success_rate],
    ["median", "Full exchange median", (e) => e.total_median_ms],
    ["p95", "p95", (e) => e.medians_ms.total_p95],
    ["computing", "Computing", (e) => e.medians_ms.computing],
    ["share", "Network share", (e) => (e.medians_ms.network ?? 0) / (e.total_median_ms || 1)],
  ];
  const sortBy = columns.find((c) => c[0] === sort.key)[2];
  const tableRows = [...shown].sort((a, b) => {
    const x = sortBy(a), y = sortBy(b);
    const d = typeof x === "string" ? x.localeCompare(y) : (x ?? -1) - (y ?? -1);
    return (sort.down ? -d : d) || (b.started || "").localeCompare(a.started || "");
  });

  return (
    <div className="screen-col long">
      <div className="card controls wrap">
        <div className="field" style={{ flex: "none" }}>Implementations
          <div className="chips">
            {backends.map((b) => {
              const e = list.find((x) => x.backend === b);
              return (
                <button key={b} className={`chip ${hiddenBackends.has(b) ? "c-mut off" : "c-mut picked"}`}
                        onClick={() => toggle(hiddenBackends, setHiddenBackends, b)}>
                  <i className="sw" style={{ background: implColor(e) }} />{implName(e)}
                </button>
              );
            })}
          </div>
        </div>
        <div className="field" style={{ flex: 3 }}>Network conditions
          <div className="chips">
            {conditions.map((c) => (
              <button key={c} className={`chip ${hiddenConditions.has(c) ? "c-mut off" : "c-mut picked"}`}
                      onClick={() => toggle(hiddenConditions, setHiddenConditions, c)}>{c}</button>
            ))}
          </div>
        </div>
        <label className="field" style={{ flex: "none", width: 200 }}>Charts show
          <select className="input" value={measureKey} onChange={(e) => setMeasureKey(e.target.value)}>
            {MEASURES.map((m) => <option key={m.key} value={m.key}>{m.name}</option>)}
          </select>
        </label>
        <div className="field" style={{ flex: "none" }}>Scale
          <div className="seg">
            <button className={!log ? "on" : ""} onClick={() => setLog(false)}>Linear</button>
            <button className={log ? "on" : ""} onClick={() => setLog(true)}>Log</button>
          </div>
        </div>
        <label className="check" style={{ alignSelf: "center" }}>
          <input type="checkbox" checked={latestOnly} onChange={(e) => setLatestOnly(e.target.checked)} />
          Only the latest of each condition and implementation
        </label>
      </div>

      <div className="tiles">
        <div className="kpi"><div className="l">Experiments shown</div><div className="v">{shown.length}</div>
          <div className="s">{new Set(shown.map((e) => e.condition)).size} network conditions · {new Set(shown.map((e) => e.backend)).size} implementations</div></div>
        <div className="kpi"><div className="l">Trials measured</div><div className="v">{trials.toLocaleString("en-US")}</div>
          <div className="s">warm-up trials left out</div></div>
        <div className="kpi"><div className="l">Fastest {measure.name.toLowerCase()} (median)</div>
          <div className="v">{fmtMs(fastest?.v)} <small>ms</small></div>
          <div className="s">{fastest ? `${fastest.e.condition} · ${implName(fastest.e)}` : "—"}</div></div>
        <div className="kpi"><div className="l">Slowest {measure.name.toLowerCase()} (median)</div>
          <div className="v">{fmtMs(slowest?.v)} <small>ms</small></div>
          <div className="s">{slowest ? `${slowest.e.condition} · ${implName(slowest.e)}` : "—"}</div></div>
      </div>

      {(unstable.length > 0 || failing.length > 0) && (
        <div className="info">
          <b>Worth a closer look: </b>
          {failing.length > 0 && <>{failing.length} with failed or timed-out exchanges; </>}
          {unstable.length > 0 && <>{unstable.length} whose p95 is over 1.5 × the median (unstable times: {
            [...new Set(unstable.map((e) => e.condition))].join(", ")})</>}.
          <span className="note"> Tick them in the table and open the deep dive.</span>
        </div>
      )}

      <div className="split" style={{ flex: "none" }}>
        <div className="card chart-card" style={{ flex: 1 }}>
          <h3>MATRIX · {measure.name.toUpperCase()} (MEDIAN, LATEST EXPERIMENT)</h3>
          <div className="chart-body">
            <Matrix
              rows={conditions.filter((c) => !hiddenConditions.has(c)).map((c) => ({ key: c, label: c,
                note: (list.find((e) => e.condition === c)?.netem || "").replace("none", "") }))}
              cols={backends.filter((b) => !hiddenBackends.has(b)).map((b) => ({ key: b, label: implName(list.find((e) => e.backend === b)) }))}
              cell={(r, c) => { const x = latest.get(`${r.key}|${c.key}`); return x && { id: x.e.id, value: measure.median(x.e), count: x.count }; }}
              onPick={(id) => openDeepDive([id])} />
            <div className="note">darker = slower · one cell per network condition and implementation · "not run" shows what is missing</div>
          </div>
        </div>
      </div>

      <div className="grid2">
        <div className="card chart-card">
          <h3>{measure.name.toUpperCase()} PER EXPERIMENT</h3>
          <div className="chart-body">
            <Legend items={backends.filter((b) => !hiddenBackends.has(b)).map((b) => {
              const e = list.find((x) => x.backend === b); return { label: implName(e), color: implColor(e) }; })} />
            <DotRange groups={groups} log={log} colorOf={implColor} onPick={(id) => openDeepDive([id])} />
            <div className="note">dot: median · line: up to the 95th percentile (long line = unstable times) · grouped by network condition</div>
          </div>
        </div>
        <div className="card chart-card">
          <h3>COMPUTING AND NETWORK<span className="sp"></span>
            <div className="seg small">
              <button className={!share ? "on" : ""} onClick={() => setShare(false)}>ms</button>
              <button className={share ? "on" : ""} onClick={() => setShare(true)}>share</button></div></h3>
          <div className="chart-body">
            <Legend items={[{ label: "Computing: KeyGen + Encaps + Decaps", color: "#2370cd" }, { label: "Network & set-up", color: "#b8c2cc" }]} />
            <StackedBars share={share} onPick={(id) => openDeepDive([id])}
              parts={[{ key: "computing", name: "Computing", color: "#2370cd" }, { key: "network", name: "Network & set-up", color: "#b8c2cc" }]}
              rows={groups.flatMap((g) => g.rows.map((r) => {
                const e = shown.find((x) => x.id === r.id);
                return { key: e.id, label: `${g.name} · ${implShort(e)} · ${shortDate(e.started).slice(5)}`, values: { computing: e.medians_ms.computing, network: e.medians_ms.network } };
              }))} />
            <div className="note">medians · where the network takes most of the exchange, faster cryptography changes little (Rios &amp; Montenegro, 2026)</div>
          </div>
        </div>
      </div>

      <div className="card" style={{ minHeight: 360 }}>
        <h3>ALL EXPERIMENTS<span className="sp"></span>
          <span className="note">{ticked.length ? `${ticked.length} ticked (up to ${MAX_EXPERIMENTS})` : "tick experiments to compare them"}</span>
          {ticked.length > 0 && <button className="btn sec slim" onClick={() => setTicked([])}>Clear</button>}
          <button className="btn slim" disabled={!ticked.length} onClick={() => openDeepDive(ticked)}>Deep dive into the ticked ({ticked.length})</button>
        </h3>
        <div className="scroll">
          <table className="metrics overview-table">
            <thead><tr><th></th>
              {columns.map(([key, name]) => (
                <th key={key} className={`sortable ${["condition", "implementation", "started"].includes(key) ? "" : "num"}`}
                    onClick={() => setSort({ key, down: sort.key === key ? !sort.down : false })}>
                  {name}{sort.key === key ? (sort.down ? " ▼" : " ▲") : ""}</th>))}
              <th>Run</th></tr></thead>
            <tbody>
              {tableRows.map((e) => {
                const shareNet = e.medians_ms.network / e.total_median_ms;
                return (
                  <tr key={e.id} className={ticked.includes(e.id) ? "sel" : ""} onClick={() => tick(e.id)}>
                    <td><input type="checkbox" readOnly checked={ticked.includes(e.id)} /></td>
                    <td><b>{e.condition}</b></td>
                    <td><i className="sw" style={{ background: implColor(e) }} />{implName(e)}</td>
                    <td>{shortDate(e.started)}</td>
                    <td className="num">{e.trials}{e.trials < 30 && <span className="note"> (&lt;30)</span>}</td>
                    <td className="num">{e.success_rate < 1 ? <span className="chip c-bad small">{(e.success_rate * 100).toFixed(0)}%</span> : "100%"}</td>
                    <td className="num">{fmtMs(e.total_median_ms)} ms</td>
                    <td className="num">{fmtMs(e.medians_ms.total_p95)} ms</td>
                    <td className="num">{fmtMs(e.medians_ms.computing)} ms</td>
                    <td className="num">{Number.isFinite(shareNet) ? `${(shareNet * 100).toFixed(0)}%` : "—"}</td>
                    <td><button className="linklike" onClick={(ev) => { ev.stopPropagation(); openDeepDive([e.id]); }}>{e.folder}</button></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
