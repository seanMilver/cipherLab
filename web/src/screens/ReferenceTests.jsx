// Screen 2 · Reference tests (FR-04, FR-05).
// Runs the NIST ACVP vectors on one implementation through POST /api/conformance, which calls the
// same run_suite as `cipherlab conformance`, and shows the match report case by case.
import { useEffect, useMemo, useState } from "react";
import { getJSON, postJSON } from "../api.js";

const IMPLEMENTATIONS = {
  dsl: "Our ML-KEM spec · fast engine",
  interpreter: "Our ML-KEM spec · reference interpreter (slow, ~80 s)",
  openssl: "OpenSSL (reference library)",
};
const OPERATION_NAMES = { keygen: "KeyGen", encaps: "Encaps", decaps: "Decaps",
                          check_ek: "Check ek", check_dk: "Check dk" };
const RESULT_CHIPS = {
  "match": ["c-ok", "✓ Match"],
  "behaviour passed": ["c-ok", "✓ Behaviour passed"],
  "failed": ["c-bad", "✗ Failed"],
  "not tested": ["c-mut", "Not tested"],
};
const STATUSES = Object.keys(RESULT_CHIPS);

const operationName = (op) => OPERATION_NAMES[op] || op;
const capitalise = (text) => text ? text[0].toUpperCase() + text.slice(1) : "—";
const countStatuses = (results) =>
  Object.fromEntries(STATUSES.map((s) => [s, results.filter((r) => r.status === s).length]));

export default function ReferenceTests() {
  const [options, setOptions] = useState(null);
  const [backend, setBackend] = useState("dsl");
  const [operation, setOperation] = useState("all");
  const [limit, setLimit] = useState("all");
  const [report, setReport] = useState(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState(null);
  const [selected, setSelected] = useState(null);   // the case shown in "Failure details"
  const [filter, setFilter] = useState(null);       // show only one status (click a count)

  useEffect(() => { getJSON("/api/conformance/options").then(setOptions, (e) => setError(e.message)); }, []);

  async function runTests() {
    setRunning(true); setError(null); setFilter(null);
    try {
      const data = await postJSON("/api/conformance", {
        backend,
        operations: operation === "all" ? null : [operation],
        limit: limit === "all" ? null : Number(limit),
      });
      setReport({ ...data, backendName: backend });   // remember which implementation ran
      const firstFailure = data.results.find((r) => r.status === "failed");
      setSelected(firstFailure ? firstFailure.case : null);
    } catch (e) {
      setError(e.message);
    } finally {
      setRunning(false);
    }
  }

  async function rerun(caseLabel) {
    setRunning(true); setError(null);
    try {
      const data = await postJSON("/api/conformance", { backend: report.backendName, cases: [caseLabel] });
      const fresh = data.results[0];
      setReport((old) => ({ ...old, results: old.results.map((r) => (r.case === caseLabel ? fresh : r)) }));
    } catch (e) {
      setError(e.message);
    } finally {
      setRunning(false);
    }
  }

  const results = report ? report.results : [];
  const counts = useMemo(() => countStatuses(results), [results]);
  const shown = filter ? results.filter((r) => r.status === filter) : results;
  const chosen = results.find((r) => r.case === selected) || null;

  return (
    <div className="screen-col">
      <div className="card controls">
        <label className="field" style={{ flex: 2 }}>Reference source
          <div className="input ro">{options ? `NIST ACVP · ML-KEM keyGen + encapDecap · ${options.cases} cases` : "…"}</div>
        </label>
        <label className="field">Parameter set
          <div className="input ro mono">{options ? options.algorithm : "…"}</div>
        </label>
        <label className="field" style={{ flex: 2 }}>Implementation
          <select className="input" value={backend} onChange={(e) => setBackend(e.target.value)} disabled={running}>
            {(options ? options.backends : ["dsl"]).map((b) => (
              <option key={b} value={b}>{IMPLEMENTATIONS[b] || b}</option>
            ))}
          </select>
        </label>
        <label className="field">Operations
          <select className="input" value={operation} onChange={(e) => setOperation(e.target.value)} disabled={running}>
            <option value="all">All operations</option>
            {options && Object.entries(options.operations).map(([op, n]) => (
              <option key={op} value={op}>{operationName(op)} ({n})</option>
            ))}
          </select>
        </label>
        <label className="field">Cases per group
          <select className="input" value={limit} onChange={(e) => setLimit(e.target.value)} disabled={running}>
            <option value="all">All</option>
            <option value="1">1</option>
            <option value="2">2</option>
            <option value="5">5</option>
          </select>
        </label>
        <button className="btn run" onClick={runTests} disabled={running || !options}>
          {running ? "Running…" : "▶ Run tests"}
        </button>
      </div>

      {error && <div className="err">{error}</div>}

      <div className="split">
        <div className="card" style={{ flex: 1.9 }}>
          <h3>
            RESULTS{report && <> · BUILD <code>{report.backend.version}</code></>}
            <span className="sp"></span>
            {report && STATUSES.map((s) => counts[s] > 0 && (
              <button key={s} className={`chip ${RESULT_CHIPS[s][0]} ${filter === s ? "picked" : ""}`}
                      title="Show only these" onClick={() => setFilter(filter === s ? null : s)}>
                {counts[s]} {s}
              </button>
            ))}
          </h3>
          {!report ? (
            <div className="content note">
              {running ? "Running the NIST vectors…" : "Choose an implementation and press Run tests."}
            </div>
          ) : (
            <div className="scroll">
              <table>
                <thead>
                  <tr><th>Case</th><th>Operation</th><th>Check type</th><th>Reference</th><th>Result</th></tr>
                </thead>
                <tbody>
                  {shown.map((r) => (
                    <tr key={r.case} className={`${r.status === "failed" ? "bad" : ""} ${r.case === selected ? "sel" : ""}`}
                        onClick={() => setSelected(r.case)}>
                      <td className="mono">{r.case.split(" ")[1]}</td>
                      <td className="mono">{operationName(r.operation)}</td>
                      <td>{capitalise(r.check)}</td>
                      <td>ACVP · {r.case.split(" ")[0]}</td>
                      <td><span className={`chip ${RESULT_CHIPS[r.status][0]}`}>{RESULT_CHIPS[r.status][1]}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {report && (
            <div className="cardfoot note">
              {IMPLEMENTATIONS[report.backendName] || report.backend.name} · {report.backend.engine} ·
              vectors {report.reference.version} (pinned) · run time {report.seconds.toFixed(1)} s
              {report.saved && <> · saved in <code>{report.saved}</code></>}
            </div>
          )}
        </div>

        <CaseDetails result={chosen} running={running} onRerun={rerun} />
      </div>
    </div>
  );
}

// The right-hand panel: what was compared and, for a failure, where the bytes differ.
function CaseDetails({ result, running, onRerun }) {
  if (!result) {
    return (
      <div className="card" style={{ flex: 1 }}>
        <h3>CASE DETAILS</h3>
        <div className="content note">Click a case in the table to see its details.</div>
      </div>
    );
  }
  const failed = result.status === "failed";
  return (
    <div className="card" style={{ flex: 1 }}>
      <h3>{failed ? "FAILURE DETAILS" : "CASE DETAILS"} · <code>{result.case}</code></h3>
      <div className="content details">
        <p>Operation: <b>{operationName(result.operation)}</b> · parameter set <span className="mono">ML-KEM-768</span></p>
        <p>Check: {capitalise(result.check)}</p>
        <p>Result: <span className={`chip ${RESULT_CHIPS[result.status][0]}`}>{RESULT_CHIPS[result.status][1]}</span>
           {result.seconds > 0 && <span className="note"> · {(result.seconds * 1000).toFixed(1)} ms</span>}</p>

        {(result.mismatch || []).map((m) => <Mismatch key={m.output} item={m} />)}

        <Explanation result={result} />

        <div className="buttons">
          <button className="btn sec" title="Open the spec at the block this case tests"
                  onClick={() => { window.location.hash = `1?block=${encodeURIComponent(operationName(result.operation))}`; }}>
            Open in editor</button>
          <button className="btn sec" disabled={running || result.status === "not tested" && !result.detail.startsWith("left out")}
                  onClick={() => onRerun(result.case)}>Re-run this case</button>
        </div>
      </div>
    </div>
  );
}

// One sentence on what the result means. Byte details, when there are any, already say it for a failure.
function Explanation({ result }) {
  const hasBytes = (result.mismatch || []).length > 0;
  switch (result.status) {
    case "match":
      return <div className="info">Every output is byte-for-byte equal to NIST's expected value.</div>;
    case "behaviour passed":
      return <div className="info">NIST built this case from bad input ({result.detail}). The implementation
        behaved as the standard requires and gave exactly the bytes NIST expects.</div>;
    case "failed":
      return hasBytes ? null : <div className="err">{result.detail}</div>;
    default:
      return <div className="info">Not run: {result.detail}.</div>;
  }
}

// Expected and actual bytes of one public output, 8 per row, with the differing bytes marked.
function Mismatch({ item }) {
  if (item.secret) {
    return (
      <div className="info">
        Output <b className="mono">{item.output}</b> is secret, so its bytes are not shown (NFR-05).
        {item.first_difference !== undefined && <> It first differs at byte {item.first_difference}.</>}
      </div>
    );
  }
  if (item.actual_length === null) {
    return <div className="err">Output <b className="mono">{item.output}</b> is missing.</div>;
  }
  const bytes = (hex) => hex.match(/../g) || [];
  const want = bytes(item.expected);
  const got = bytes(item.actual);
  const grid = (values, other, kind) => {
    const rows = [];
    for (let i = 0; i < Math.max(values.length, 1); i += 8) {
      rows.push(
        <div key={i}>
          <span className="off">{item.offset + i}</span>
          {values.slice(i, i + 8).map((b, j) => (
            <span key={j} className={b !== other[i + j] ? kind : ""}>{b}</span>
          ))}
        </div>,
      );
    }
    return <div className="hex">{rows}</div>;
  };
  return (
    <div>
      <p className="label">Expected output <span className="mono">{item.output}</span> (ACVP), from byte {item.offset}</p>
      {grid(want, got, "want")}
      <p className="label">Actual output</p>
      {grid(got, want, "got")}
      <div className="err">
        First difference at byte {item.first_difference}
        {item.expected_length !== item.actual_length &&
          <> · lengths differ: expected {item.expected_length}, got {item.actual_length} bytes</>}.
      </div>
    </div>
  );
}
