// What screen 4's two views share: names, the metrics read from a report, and their caveats.

export function implementationLabel(impl) {
  if (!impl) return "";
  if (impl.engine?.startsWith("cipherlab-interpreter")) return "Our spec · interpreter";
  if (impl.name?.startsWith("cipherlab")) return "Our spec · fast engine";
  return impl.name === "openssl" ? "OpenSSL" : impl.name;
}

// Implementations keep the same colour slot everywhere (colour follows the entity).
export const IMPLEMENTATION_SLOT = { dsl: 0, openssl: 1, interpreter: 2 };

export const shortDate = (iso) => (iso ? iso.slice(0, 16).replace("T", " ") : "");
export const experimentLabel = (e) =>
  `${e.condition} · ${implementationLabel(e.implementation)} · ${shortDate(e.started)}`;
export const shortLabel = (e) => `${e.condition} · ${implementationLabel(e.implementation).replace("Our spec · ", "")} · ${shortDate(e.started).slice(5)}`;

// The measures the charts can show, read from each trial (in milliseconds).
export const MEASURES = [
  { key: "total", name: "Full exchange" },
  { key: "network", name: "Network & set-up" },
  { key: "keygen", name: "KeyGen" },
  { key: "encaps", name: "Encaps" },
  { key: "decaps", name: "Decaps" },
];

const times = (report) => report.summary.times_ms;
const stat = (key, which) => (report) => times(report)[key]?.[which];
export const computing = (report) => {
  const parts = ["keygen wall", "encaps wall", "decaps wall"].map((k) => times(report)[k]?.median);
  return parts.every((v) => v !== undefined) ? parts.reduce((a, b) => a + b, 0) : undefined;
};
export const totalMedian = stat("total wall", "median");

// Each row is one number taken from a report. "better" says which direction is an improvement.
export const METRICS = [
  { name: "KeyGen · wall time (median)", unit: "ms", get: stat("keygen wall", "median"), better: "lower" },
  { name: "Encaps · wall time (median)", unit: "ms", get: stat("encaps wall", "median"), better: "lower" },
  { name: "Decaps · wall time (median)", unit: "ms", get: stat("decaps wall", "median"), better: "lower" },
  { name: "Decaps · CPU time (median)", unit: "ms", get: stat("decaps cpu", "median"), better: "lower", cpu: true },
  { name: "Computing, all three operations (sum of medians)", unit: "ms", get: computing, better: "lower" },
  { name: "Network and set-up (median)", unit: "ms", get: stat("other wall", "median"), better: "lower" },
  { name: "Network and set-up (p95)", unit: "ms", get: stat("other wall", "p95"), better: "lower" },
  { name: "Full exchange (median)", unit: "ms", get: totalMedian, better: "lower" },
  { name: "Full exchange (p95)", unit: "ms", get: stat("total wall", "p95"), better: "lower" },
  { name: "Full exchange (slowest)", unit: "ms", get: stat("total wall", "max"), better: "lower" },
  { name: "Network share of the exchange (medians)", unit: "%",
    get: (r) => { const t = totalMedian(r), o = stat("other wall", "median")(r); return t && o !== undefined ? (100 * o) / t : undefined; },
    better: "none" },
  { name: "Success rate", unit: "%", get: (r) => r.summary.success_rate * 100, better: "higher" },
  { name: "Bytes client → server", unit: "B", get: (r) => r.summary.bytes?.["client -> server"], better: "lower" },
  { name: "Bytes server → client", unit: "B", get: (r) => r.summary.bytes?.["server -> client"], better: "lower" },
];

export function format(value, unit) {
  if (value === undefined || value === null || Number.isNaN(value)) return "—";
  if (unit === "B") return Math.round(value).toLocaleString("en-US");
  if (unit === "%") return value.toFixed(1);
  return value >= 100 ? value.toFixed(0) : value.toFixed(1);
}

// Change from a (the reference) to b, in percent.
export function change(a, b) {
  if (a === undefined || b === undefined || a === null || b === null || a === 0) return null;
  return ((b - a) / a) * 100;
}

// "+7.0%", "−11.1%", or "×14" when it more than triples.
export function changeText(c, a, b) {
  if (c === null) return "—";
  if (c > 200) { const r = b / a; return `×${r.toFixed(r >= 10 ? 0 : 1)}`; }
  return `${c > 0 ? "+" : c < 0 ? "−" : ""}${Math.abs(c).toFixed(1)}%`;
}

const cpuIsCoarse = (report) => (report.setup.cpu_clock_step_ms ?? 0) > 1;
// CPU time is measured for our Python process only; OpenSSL works in a separate program.
const cpuMisses = (report) => report.implementation.name === "openssl";
export const cpuNote = (report) =>
  cpuMisses(report) ? "CPU time leaves out the separate openssl program, so it is not meaningful here"
    : cpuIsCoarse(report) ? "CPU clock too coarse on this computer for times this short" : null;

// What a reader must keep in mind about these numbers.
export function caveats(report) {
  const notes = [];
  const impl = report.implementation;
  if (impl.name?.startsWith("cipherlab")) notes.push("Times include the execution engine's overhead (Python)");
  if (impl.name === "openssl") notes.push("Times include starting the openssl program for each operation");
  if (cpuMisses(report)) notes.push("CPU times leave out the openssl program");
  if (cpuIsCoarse(report)) notes.push(`CPU times are coarse: the clock steps every ${report.setup.cpu_clock_step_ms.toFixed(1)} ms`);
  if (report.setup.memory) notes.push("Memory was tracked, which slows Python down");
  if (report.trials < 30) notes.push(`Only ${report.trials} trials: fewer than the 30 the review asks for`);
  return notes;
}

export function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  a.click();
  URL.revokeObjectURL(url);
}

export const csv = (rows) => rows.map((r) => r.map((s) => `"${String(s ?? "").replaceAll('"', '""')}"`).join(",")).join("\n");

// Group saved experiments by the run (folder) they belong to, for the pickers.
export function byFolder(list) {
  const groups = new Map();
  for (const e of list || []) {
    if (!groups.has(e.folder)) groups.set(e.folder, []);
    groups.get(e.folder).push(e);
  }
  return [...groups.entries()];
}

// The point the literature review makes (Rios & Montenegro, 2026): a change in the operations
// does not show up one-to-one in the connection time.
export function comparisonSentence(reference, report) {
  const c = change(computing(reference), computing(report));
  const t = change(totalMedian(reference), totalMedian(report));
  if (c === null || t === null) return "";
  return `Compared with the reference, computing changed by ${changeText(c, computing(reference), computing(report))} ` +
    `and the full exchange by ${changeText(t, totalMedian(reference), totalMedian(report))} (medians).`;
}
