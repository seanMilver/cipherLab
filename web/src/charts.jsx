// Small SVG charts for screen 4 (Results). No chart library: each chart is a few marks.
// Rules followed everywhere: thin marks, a legend whenever there are two or more series,
// a tooltip on every mark, axis text in the text colours (never in a series colour), and a
// table of the same numbers next to every chart.
import { useEffect, useRef, useState } from "react";

// Categorical colours, assigned in this fixed order and never cycled (validated for
// colour-blind separation on a white surface). Slots 1-3 also pass when every pair is compared.
export const SERIES = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17"];
// Parts of one exchange: the three operations in one blue ramp, the network in grey.
export const PARTS = [
  { key: "keygen", name: "KeyGen", color: "#0f4a96" },
  { key: "encaps", name: "Encaps", color: "#2370cd" },
  { key: "decaps", name: "Decaps", color: "#6aabf1" },
  { key: "network", name: "Network & set-up", color: "#b8c2cc" },
];
// Sequential blue for magnitudes (the matrix), light = small.
const RAMP = ["#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e"];
const INK = "#14213D", INK2 = "#6B7785", GRID = "#EEF1F4", AXIS = "#C9D2DA";

// ---------------------------------------------------------------- numbers --

// Nearest-rank percentile, as the saved reports compute it (simulation/experiment.py), so the
// charts and the tables show the same medians and p95s.
export function quantile(sorted, q) {
  if (!sorted.length) return undefined;
  return sorted[Math.max(0, Math.ceil(q * sorted.length) - 1)];
}

export const fmtMs = (v) => (v === undefined || v === null || Number.isNaN(v)) ? "—"
  : v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2);

function niceTicks(lo, hi, count = 5) {
  const step0 = (hi - lo) / count;
  const mag = 10 ** Math.floor(Math.log10(step0 || 1));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => s >= step0) || mag * 10;
  const ticks = [];
  for (let t = Math.ceil(lo / step) * step; t <= hi + step * 1e-9; t += step) ticks.push(+t.toFixed(10));
  return ticks;
}

function logTicks(lo, hi) {
  const ticks = [];
  for (let e = Math.floor(Math.log10(lo)); e <= Math.ceil(Math.log10(hi)); e++)
    for (const m of [1, 2, 5]) { const t = m * 10 ** e; if (t >= lo * 0.999 && t <= hi * 1.001) ticks.push(t); }
  return ticks;
}

// A scale from data to pixels, linear or logarithmic, with its ticks.
export function makeScale(values, [from, to], { log = false, zero = !log } = {}) {
  const clean = values.filter((v) => v !== undefined && v !== null && (!log || v > 0));
  let lo = clean.length ? Math.min(...clean) : 0, hi = clean.length ? Math.max(...clean) : 1;
  if (log) {
    lo = Math.max(lo * 0.8, 1e-3); hi = hi * 1.15;
    const a = Math.log10(lo), b = Math.log10(hi);
    const f = (v) => from + ((Math.log10(Math.max(v, lo)) - a) / (b - a)) * (to - from);
    return Object.assign(f, { ticks: logTicks(lo, hi), lo, hi });
  }
  if (zero) lo = Math.min(0, lo);
  const ticks = niceTicks(lo, hi === lo ? lo + 1 : hi);
  lo = Math.min(lo, ticks[0]); hi = Math.max(hi, ticks[ticks.length - 1]);
  const f = (v) => from + ((v - lo) / (hi - lo || 1)) * (to - from);
  return Object.assign(f, { ticks, lo, hi });
}

const tickLabel = (t) => (t >= 1000 ? `${(t / 1000).toLocaleString("en-US")}k`.replace(".0k", "k") : `${+t.toPrecision(3)}`);

// ---------------------------------------------------------------- frame --

function useWidth() {
  const ref = useRef(null);
  const [width, setWidth] = useState(600);
  useEffect(() => {
    if (!ref.current) return;
    const observer = new ResizeObserver(([e]) => setWidth(Math.max(280, e.contentRect.width)));
    observer.observe(ref.current);
    return () => observer.disconnect();
  }, []);
  return [ref, width];
}

// The chart's box: measures its width and places one tooltip.
function Frame({ height, children, tip, label }) {
  const [ref, width] = useWidth();
  return (
    <div className="chart" ref={ref} role="img" aria-label={label}>
      <svg width={width} height={height}>{children(width)}</svg>
      {tip && <div className="tip" style={{ left: Math.min(tip.x + 12, width - 230), top: Math.max(0, tip.y - 10) }}>{tip.body}</div>}
    </div>
  );
}

function XAxis({ scale, y, top, unit }) {
  return (
    <g>
      {scale.ticks.map((t) => (
        <g key={t}>
          <line x1={scale(t)} x2={scale(t)} y1={top} y2={y} stroke={GRID} />
          <text x={scale(t)} y={y + 14} textAnchor="middle" fontSize="11" fill={INK2}>{tickLabel(t)}</text>
        </g>
      ))}
      <line x1={scale(scale.lo)} x2={scale(scale.hi)} y1={y} y2={y} stroke={AXIS} />
      {unit && <text x={scale(scale.hi)} y={y + 28} textAnchor="end" fontSize="11" fill={INK2}>{unit}</text>}
    </g>
  );
}

function YAxis({ scale, x, right, unit }) {
  return (
    <g>
      {scale.ticks.map((t) => (
        <g key={t}>
          <line x1={x} x2={right} y1={scale(t)} y2={scale(t)} stroke={GRID} />
          <text x={x - 6} y={scale(t) + 4} textAnchor="end" fontSize="11" fill={INK2}>{tickLabel(t)}</text>
        </g>
      ))}
      {unit && <text x={x - 6} y={scale(scale.hi) - 10} textAnchor="end" fontSize="11" fill={INK2}>{unit}</text>}
    </g>
  );
}

export function Legend({ items }) {
  return (
    <div className="legend">
      {items.map((i) => (
        <span key={i.label}><i style={{ background: i.color }} />{i.label}</span>
      ))}
    </div>
  );
}

const cut = (s, n) => (s.length > n ? s.slice(0, n - 1) + "…" : s);

// ---------------------------------------------------------------- distribution --
// One row per series: every trial as a dot (spread vertically so they don't hide each other),
// the middle half as a box, the median as a line, the 95th percentile as a tick.

export function Distribution({ series, log, unit = "ms" }) {
  const [tip, setTip] = useState(null);
  const row = 56, top = 8, left = 270, height = top + series.length * row + 34;
  const all = series.flatMap((s) => s.values);
  return (
    <Frame height={height} tip={tip} label="Distribution of the trials of each experiment">
      {(width) => {
        const x = makeScale(all, [left, width - 16], { log });
        return (
          <g onMouseLeave={() => setTip(null)}>
            <XAxis scale={x} y={top + series.length * row} top={top} unit={unit} />
            {series.map((s, i) => {
              const sorted = [...s.values].sort((a, b) => a - b);
              const q1 = quantile(sorted, .25), q2 = quantile(sorted, .5), q3 = quantile(sorted, .75), p95 = quantile(sorted, .95);
              const cy = top + i * row + row / 2;
              const summary = <><b>{s.label}</b><br />median {fmtMs(q2)} · middle half {fmtMs(q1)}–{fmtMs(q3)} · p95 {fmtMs(p95)} {unit}<br />{sorted.length} trials</>;
              return (
                <g key={s.key}>
                  <text x={left - 10} y={cy + 4} textAnchor="end" fontSize="12" fill={INK}>{cut(s.label, 44)}</text>
                  {sorted.length > 0 && <>
                    <rect x={x(q1)} y={cy - 12} width={Math.max(2, x(q3) - x(q1))} height={24} rx={4}
                          fill={s.color} fillOpacity=".12" stroke={s.color} strokeOpacity=".5"
                          onMouseMove={(e) => setTip({ x: e.nativeEvent.offsetX, y: e.nativeEvent.offsetY, body: summary })} />
                    <line x1={x(q2)} x2={x(q2)} y1={cy - 14} y2={cy + 14} stroke={INK} strokeWidth="2" />
                    <line x1={x(p95)} x2={x(p95)} y1={cy - 7} y2={cy + 7} stroke={INK2} strokeWidth="1.5" strokeDasharray="3 2" />
                  </>}
                  {s.values.map((v, j) => (
                    <circle key={j} cx={x(v)} cy={cy + (((j * 37) % 17) - 8)} r={4} fill={s.color} stroke="#fff" strokeWidth="1.5"
                            onMouseMove={(e) => setTip({ x: e.nativeEvent.offsetX, y: e.nativeEvent.offsetY,
                              body: <><b>{s.label}</b><br />trial {s.trials?.[j] ?? j + 1}: {fmtMs(v)} {unit}</> })} />
                  ))}
                </g>
              );
            })}
          </g>
        );
      }}
    </Frame>
  );
}

// ---------------------------------------------------------------- cumulative --
// For each time on the x axis: the share of trials that had finished by then.

export function Cumulative({ series, log, unit = "ms" }) {
  const [hover, setHover] = useState(null);
  const height = 260, top = 14, left = 46, bottom = height - 34;
  const all = series.flatMap((s) => s.values);
  return (
    <Frame height={height} label="Cumulative distribution of the trials" tip={hover && {
      x: hover.px, y: top + 10, body: <><b>by {fmtMs(hover.v)} {unit}</b>{series.map((s) => (
        <div key={s.key}><i className="sw" style={{ background: s.color }} />{cut(s.label, 30)}: {hover.share[s.key].toFixed(0)}%</div>))}</> }}>
      {(width) => {
        const x = makeScale(all, [left, width - 16], { log });
        const y = makeScale([0, 100], [bottom, top]);
        const shareAt = (sorted, v) => (100 * sorted.filter((u) => u <= v).length) / (sorted.length || 1);
        const sortedBy = Object.fromEntries(series.map((s) => [s.key, [...s.values].sort((a, b) => a - b)]));
        const move = (e) => {
          const px = e.nativeEvent.offsetX;
          if (px < left || px > width - 16) return setHover(null);
          let lo = x.lo, hi = x.hi;   // invert the scale by bisection (works for both kinds)
          for (let k = 0; k < 40; k++) { const mid = log ? Math.sqrt(lo * hi) : (lo + hi) / 2; if (x(mid) < px) lo = mid; else hi = mid; }
          setHover({ px, v: lo, share: Object.fromEntries(series.map((s) => [s.key, shareAt(sortedBy[s.key], lo)])) });
        };
        return (
          <g onMouseMove={move} onMouseLeave={() => setHover(null)}>
            <rect x={left} y={top} width={width - 16 - left} height={bottom - top} fill="transparent" />
            <YAxis scale={y} x={left} right={width - 16} unit="%" />
            <XAxis scale={x} y={bottom} top={bottom} unit={unit} />
            {series.map((s) => {
              const sorted = sortedBy[s.key];
              if (!sorted.length) return null;
              let d = `M${x(sorted[0])},${y(0)}`;
              sorted.forEach((v, i) => { d += `V${y((100 * (i + 1)) / sorted.length)}`; if (i + 1 < sorted.length) d += `H${x(sorted[i + 1])}`; });
              return <path key={s.key} d={d} fill="none" stroke={s.color} strokeWidth="2" strokeLinejoin="round" pointerEvents="none" />;
            })}
            {hover && <line x1={hover.px} x2={hover.px} y1={top} y2={bottom} stroke={INK2} strokeWidth="1" pointerEvents="none" />}
          </g>
        );
      }}
    </Frame>
  );
}

// ---------------------------------------------------------------- trial by trial --

export function Timeline({ series, log, unit = "ms" }) {
  const [hover, setHover] = useState(null);
  const height = 260, top = 14, left = 46, bottom = height - 34;
  const longest = Math.max(1, ...series.map((s) => s.values.length));
  return (
    <Frame height={height} label="Each trial in the order it ran" tip={hover && {
      x: hover.px, y: top + 10, body: <><b>trial {hover.i + 1} of the run</b>{series.map((s) => (
        <div key={s.key}><i className="sw" style={{ background: s.color }} />{cut(s.label, 30)}: {fmtMs(s.values[hover.i])} {unit}</div>))}</> }}>
      {(width) => {
        const x = makeScale([1, longest], [left + 6, width - 22], { zero: false });
        const y = makeScale(series.flatMap((s) => s.values), [bottom, top], { log });
        const move = (e) => {
          const i = Math.round(1 + ((e.nativeEvent.offsetX - left - 6) / (width - 28 - left)) * (longest - 1)) - 1;
          setHover(i >= 0 && i < longest ? { i, px: x(i + 1) } : null);
        };
        return (
          <g onMouseMove={move} onMouseLeave={() => setHover(null)}>
            <rect x={left} y={top} width={width - 16 - left} height={bottom - top} fill="transparent" />
            <YAxis scale={y} x={left} right={width - 16} unit={unit} />
            <g>{x.ticks.filter((t) => Number.isInteger(t)).map((t) => (
              <text key={t} x={x(t)} y={bottom + 14} textAnchor="middle" fontSize="11" fill={INK2}>{t}</text>))}
              <line x1={left} x2={width - 16} y1={bottom} y2={bottom} stroke={AXIS} />
              <text x={width - 16} y={bottom + 28} textAnchor="end" fontSize="11" fill={INK2}>trial</text></g>
            {series.map((s) => (
              <polyline key={s.key} fill="none" stroke={s.color} strokeWidth="2" strokeLinejoin="round" pointerEvents="none"
                        points={s.values.map((v, i) => `${x(i + 1)},${y(v)}`).join(" ")} />
            ))}
            {hover && <>
              <line x1={hover.px} x2={hover.px} y1={top} y2={bottom} stroke={INK2} pointerEvents="none" />
              {series.map((s) => s.values[hover.i] !== undefined &&
                <circle key={s.key} cx={hover.px} cy={y(s.values[hover.i])} r={4.5} fill={s.color} stroke="#fff" strokeWidth="2" pointerEvents="none" />)}
            </>}
          </g>
        );
      }}
    </Frame>
  );
}

// ---------------------------------------------------------------- stacked bars --
// One horizontal bar per row, split into parts, in milliseconds or as a share of the whole.

export function StackedBars({ rows, parts = PARTS, share, unit = "ms", onPick }) {
  const [tip, setTip] = useState(null);
  const row = 30, top = 6, left = 270, height = top + rows.length * row + 34;
  const totals = rows.map((r) => parts.reduce((a, p) => a + (r.values[p.key] || 0), 0));
  return (
    <Frame height={height} tip={tip} label="Where the time of each exchange goes">
      {(width) => {
        const x = makeScale(share ? [0, 100] : totals, [left, width - 60]);
        return (
          <g onMouseLeave={() => setTip(null)}>
            <XAxis scale={x} y={top + rows.length * row} top={top} unit={share ? "% of the exchange" : unit} />
            {rows.map((r, i) => {
              const total = totals[i];
              let at = 0;
              const cy = top + i * row + row / 2;
              return (
                <g key={r.key} style={{ cursor: onPick ? "pointer" : "default" }} onClick={() => onPick?.(r.key)}>
                  <text x={left - 10} y={cy + 4} textAnchor="end" fontSize="12" fill={INK}>{cut(r.label, 44)}</text>
                  {parts.map((p, k) => {
                    const v = r.values[p.key] || 0;
                    const w = share ? (100 * v) / (total || 1) : v;
                    const x0 = x(at), x1 = x(at + w);
                    at += w;
                    if (x1 - x0 < 0.5) return null;
                    const last = k === parts.length - 1 || parts.slice(k + 1).every((q) => !(r.values[q.key] > 0));
                    return (
                      <path key={p.key} fill={p.color}
                            d={last ? roundedEnd(x0, cy - 10, x1 - x0, 20) : `M${x0},${cy - 10}h${Math.max(0, x1 - x0 - 2)}v20h${-Math.max(0, x1 - x0 - 2)}z`}
                            onMouseMove={(e) => setTip({ x: e.nativeEvent.offsetX, y: e.nativeEvent.offsetY,
                              body: <><b>{r.label}</b><br />{p.name}: {fmtMs(v)} {unit} · {((100 * v) / (total || 1)).toFixed(1)}%</> })} />
                    );
                  })}
                  <text x={x(share ? 100 : total) + 6} y={cy + 4} fontSize="11.5" fill={INK2}>{share ? "" : `${fmtMs(total)}`}</text>
                </g>
              );
            })}
          </g>
        );
      }}
    </Frame>
  );
}

// A bar that is square at the baseline side and rounded (4px) at its data end.
function roundedEnd(x, y, w, h) {
  const r = Math.min(4, w / 2, h / 2);
  return `M${x},${y}h${w - r}a${r},${r} 0 0 1 ${r},${r}v${h - 2 * r}a${r},${r} 0 0 1 ${-r},${r}h${-(w - r)}z`;
}

// ---------------------------------------------------------------- dot and range --
// Overview: for each experiment the median (dot) and the range from the median to p95 (line),
// grouped by network condition.

export function DotRange({ groups, log, unit = "ms", onPick, colorOf }) {
  const [tip, setTip] = useState(null);
  const row = 22, head = 24, top = 26, left = 200;
  const height = top + groups.reduce((a, g) => a + head + g.rows.length * row, 0) + 34;
  const all = groups.flatMap((g) => g.rows.flatMap((r) => [r.median, r.p95]));
  return (
    <Frame height={height} tip={tip} label="Median and 95th percentile of each experiment">
      {(width) => {
        const x = makeScale(all, [left, width - 16], { log });
        let y = top;
        const bottom = height - 34;
        return (
          <g onMouseLeave={() => setTip(null)}>
            <XAxis scale={x} y={bottom} top={top} unit={unit} />
            {x.ticks.map((t) => <text key={t} x={x(t)} y={top - 8} textAnchor="middle" fontSize="11" fill={INK2}>{tickLabel(t)}</text>)}
            {groups.map((g) => {
              const gy = y; y += head;
              return (
                <g key={g.name}>
                  <text x={8} y={gy + 16} fontSize="12" fontWeight="600" fill={INK}>{g.name}</text>
                  {g.netem && <text x={8 + 7.2 * g.name.length + 10} y={gy + 16} fontSize="11" fill={INK2}>{cut(g.netem, 40)}</text>}
                  {g.rows.map((r) => {
                    const cy = y + row / 2; y += row;
                    const body = <><b>{r.label}</b><br />{g.name}<br />median {fmtMs(r.median)} {unit} · p95 {fmtMs(r.p95)} {unit}<br />{r.trials} trials · click for the deep dive</>;
                    return (
                      <g key={r.id} style={{ cursor: "pointer" }} onClick={() => onPick?.(r.id)}
                         onMouseMove={(e) => setTip({ x: e.nativeEvent.offsetX, y: e.nativeEvent.offsetY, body })}>
                        <rect x={0} y={cy - row / 2} width={width} height={row} fill="transparent" />
                        <text x={left - 10} y={cy + 4} textAnchor="end" fontSize="11.5" fill={INK2}>{cut(r.label, 32)}</text>
                        {r.p95 !== undefined && <line x1={x(r.median)} x2={x(r.p95)} y1={cy} y2={cy} stroke={colorOf(r)} strokeWidth="2" strokeOpacity=".55" />}
                        {r.p95 !== undefined && <line x1={x(r.p95)} x2={x(r.p95)} y1={cy - 4} y2={cy + 4} stroke={colorOf(r)} strokeWidth="2" />}
                        <circle cx={x(r.median)} cy={cy} r={5} fill={colorOf(r)} stroke="#fff" strokeWidth="2" />
                      </g>
                    );
                  })}
                </g>
              );
            })}
          </g>
        );
      }}
    </Frame>
  );
}

// ---------------------------------------------------------------- matrix --
// Overview: one cell per (row, column), shaded by its value on a log scale, the number inside.

export function Matrix({ rows, cols, cell, unit = "ms", onPick }) {
  const [tip, setTip] = useState(null);
  const values = rows.flatMap((r) => cols.map((c) => cell(r, c)?.value)).filter((v) => v > 0);
  const lo = Math.log10(Math.min(...values, 1)), hi = Math.log10(Math.max(...values, 10));
  const shade = (v) => RAMP[Math.min(RAMP.length - 1, Math.floor(((Math.log10(v) - lo) / (hi - lo || 1)) * RAMP.length))];
  return (
    <div className="matrix" onMouseLeave={() => setTip(null)}>
      <table>
        <thead><tr><th>Network condition</th>{cols.map((c) => <th key={c.key} className="num">{c.label}</th>)}</tr></thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.key}>
              <td><b>{r.label}</b>{r.note && <div className="note">{r.note}</div>}</td>
              {cols.map((c) => {
                const v = cell(r, c);
                if (!v) return <td key={c.key} className="cell empty">not run</td>;
                const bg = shade(v.value);
                const dark = RAMP.indexOf(bg) >= 3;
                return (
                  <td key={c.key} className="cell" style={{ background: bg, color: dark ? "#fff" : INK }}
                      onClick={() => onPick?.(v.id)}
                      onMouseMove={(e) => setTip({ x: e.clientX, y: e.clientY,
                        body: <><b>{r.label} · {c.label}</b><br />median {fmtMs(v.value)} {unit}{v.count > 1 && <><br />latest of {v.count} experiments</>}<br />click for the deep dive</> })}>
                    {fmtMs(v.value)}<small> {unit}</small>
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
      {tip && <div className="tip fixed" style={{ left: tip.x + 14, top: tip.y + 10 }}>{tip.body}</div>}
    </div>
  );
}
