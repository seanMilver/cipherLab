// Screen 3 · Network experiment (FR-06, FR-07).
// Left: the key exchange the experiment runs, with the message sizes taken from the spec.
// Right: network conditions and the run. POST /api/run-experiment starts it in the background
// (the same run_netem / run_experiment as the CLI); GET /api/job is asked every second for progress.
import { useEffect, useRef, useState } from "react";
import { getJSON, postJSON } from "../api.js";
import { implementationLabel } from "./Report.jsx";

const IMPLEMENTATIONS = {
  dsl: "Our ML-KEM spec · fast engine",
  interpreter: "Our ML-KEM spec · reference interpreter (slow)",
  openssl: "OpenSSL (reference library)",
};
const OPERATION_NAMES = { keygen: "KeyGen", encaps: "Encaps", decaps: "Decaps" };
const PRODUCES = { keygen: "produces ek, dk", encaps: "produces K, c", decaps: "produces K" };
const CALLS = { keygen: "KeyGen()", encaps: "Encaps(ek)", decaps: "Decaps(dk, c)" };

function Slider({ label, unit, value, max, step, onChange, disabled, note }) {
  return (
    <label className="field slider-field">
      <span className="slider-head">{label}<b>{value === 0 && unit === "kbit/s" ? "unlimited" : `${value} ${unit}`}</b></span>
      <input type="range" min="0" max={max} step={step} value={value} disabled={disabled}
             onChange={(e) => onChange(Number(e.target.value))} />
      {note && <span className="note">{note}</span>}
    </label>
  );
}

export default function NetworkExperiment() {
  const [backend, setBackend] = useState("dsl");
  const [info, setInfo] = useState(null);           // scenario, profiles, docker status
  const [where, setWhere] = useState("docker");
  const [profile, setProfile] = useState("congested-wifi");
  const [net, setNet] = useState({ rtt_ms: 100, jitter_ms: 20, loss_pct: 1, rate_kbit: 10000 });
  const [trials, setTrials] = useState(30);
  const [timeout, setTimeoutSeconds] = useState(60);
  const [withBaseline, setWithBaseline] = useState(true);
  const [job, setJob] = useState(null);
  const [error, setError] = useState(null);
  const poller = useRef(null);

  useEffect(() => {
    setInfo(null);
    getJSON(`/api/scenario?backend=${backend}`).then((data) => {
      setInfo(data);
      if (!data.docker.running) setWhere("local");
    }, (e) => setError(e.message));
  }, [backend]);

  // Follow a run that is going on, also one started before this screen was opened.
  const follow = () => {
    clearInterval(poller.current);
    poller.current = setInterval(async () => {
      try {
        const status = await getJSON("/api/job");
        setJob(status);
        if (!status || status.state !== "running") clearInterval(poller.current);
      } catch (e) {
        setError(e.message);
        clearInterval(poller.current);
      }
    }, 1000);
  };
  useEffect(() => {
    getJSON("/api/job").then((status) => {
      setJob(status);
      if (status && status.state === "running") follow();
    }, () => {});
    return () => clearInterval(poller.current);
  }, []);

  function chooseProfile(name) {
    setProfile(name);
    const p = info.profiles[name];
    setNet({ rtt_ms: p.rtt_ms, jitter_ms: p.jitter_ms, loss_pct: p.loss_pct, rate_kbit: p.rate_kbit });
  }
  const change = (key) => (value) => setNet((old) => ({ ...old, [key]: value }));

  async function run() {
    setError(null);
    try {
      const status = await postJSON("/api/run-experiment", {
        backend, where, profile, ...net, trials, timeout_s: timeout, with_baseline: withBaseline,
      });
      setJob(status);
      follow();
    } catch (e) {
      setError(e.message);
    }
  }

  const running = job && job.state === "running";
  const local = where === "local";
  const ready = info && info.missing.length === 0;
  const changed = info && profile && Object.keys(net).some((k) => info.profiles[profile]?.[k] !== net[k]);

  return (
    <div className="split">
      <div className="card" style={{ flex: 1.6, minWidth: 0 }}>
        <h3>
          SCENARIO: KEY EXCHANGE WITH A KEM
          <span className="sp"></span>
          {info && (ready
            ? <span className="chip c-ok">✓ All operations available</span>
            : <span className="chip c-bad">Missing: {info.missing.map((op) => OPERATION_NAMES[op] || op).join(", ")}</span>)}
        </h3>
        <div className="content scenario">
          <div className="row">
            <label className="field">Scenario
              <select className="input" disabled><option>Key exchange (KEM) · inspired by TLS 1.3</option></select>
            </label>
            <label className="field">Implementation (client and server)
              <select className="input" value={backend} onChange={(e) => setBackend(e.target.value)} disabled={running}>
                {Object.entries(IMPLEMENTATIONS).map(([b, label]) => <option key={b} value={b}>{label}</option>)}
              </select>
            </label>
          </div>
          {info ? <Diagram info={info} /> : <p className="note">Loading the spec…</p>}
          <p className="note">
            Both sides use {info ? <><b>{implementationLabel(info.implementation)}</b> build <code>{info.implementation.version}</code></> : "…"}.
            Check on screen 2 that this build passes the NIST tests; screen 4 shows the result next to every experiment.
          </p>
        </div>
      </div>

      <div className="card" style={{ flex: 1, minWidth: 0 }}>
        <h3>NETWORK CONDITIONS &amp; RUN</h3>
        <div className="content form">
          <label className="field">Where
            <select className="input" value={where} onChange={(e) => setWhere(e.target.value)} disabled={running}>
              <option value="docker" disabled={info && !info.docker.running}>
                Docker, with network conditions{info && !info.docker.running ? " (Docker not running)" : ""}</option>
              <option value="local">This computer, no network conditions</option>
            </select>
          </label>
          {info && !info.docker.running && <span className="note warn">{info.docker.reason}.</span>}

          <label className="field">Network profile
            <select className="input" value={profile} onChange={(e) => chooseProfile(e.target.value)} disabled={running || local || !info}>
              {info && Object.entries(info.profiles).map(([name, p]) => <option key={name} value={name}>{p.label}</option>)}
            </select>
            <span className="note">{changed ? "Changed from the profile: saved as a custom condition. " : ""}Example settings, not measured networks.</span>
          </label>

          <Slider label="Delay (round trip)" unit="ms" value={net.rtt_ms} max={1000} step={10}
                  onChange={change("rtt_ms")} disabled={running || local} note={`each direction ${net.rtt_ms / 2} ms`} />
          <Slider label="Jitter (each direction)" unit="ms" value={net.jitter_ms} max={100} step={1}
                  onChange={change("jitter_ms")} disabled={running || local} />
          <Slider label="Packet loss (each direction)" unit="%" value={net.loss_pct} max={20} step={0.5}
                  onChange={change("loss_pct")} disabled={running || local} />
          <label className="field">Bandwidth (each direction, kbit/s, 0 = unlimited)
            <input className="input" type="number" min="0" step="100" value={net.rate_kbit} disabled={running || local}
                   onChange={(e) => change("rate_kbit")(Math.max(0, Number(e.target.value)))} />
          </label>

          <div className="row">
            <label className="field">Trials
              <input className="input" type="number" min="1" max="1000" value={trials} disabled={running}
                     onChange={(e) => setTrials(Math.max(1, Number(e.target.value)))} />
            </label>
            <label className="field">Timeout per message (s)
              <input className="input" type="number" min="1" max="600" value={timeout} disabled={running}
                     onChange={(e) => setTimeoutSeconds(Math.max(1, Number(e.target.value)))} />
            </label>
          </div>
          {trials < 30 && <span className="note warn">Fewer than 30 trials: below the review's minimum (NFR-03). Fine for trying things out.</span>}

          <label className="check">
            <input type="checkbox" checked={withBaseline} disabled={running || local} onChange={(e) => setWithBaseline(e.target.checked)} />
            Also run the baseline (no impairment), to compare with
          </label>

          <button className="btn big" onClick={run} disabled={running || !ready}>
            {running ? "Running…" : "▶ Run experiment"}</button>
          <span className="note">
            {local ? "Client and server run as two processes on this computer; no network conditions."
                   : "Client and server run as two separate containers in Docker. Network conditions are set with tc netem."}
          </span>

          {error && <div className="err">{error}</div>}
          {job && <Progress job={job} />}
        </div>
      </div>
    </div>
  );
}

function Diagram({ info }) {
  const step = (op) => info.steps.find((s) => s.operation === op);
  const box = (op) => (
    <div className={`op ${step(op).present ? "" : "missing"}`}>
      <span className="nm mono">{CALLS[op]}</span>
      <span className="note">{step(op).present ? PRODUCES[op] : "missing in this spec"}</span>
    </div>
  );
  const [ek, c, confirm] = info.messages;
  const bytes = (m) => (m.bytes ? `${m.bytes.toLocaleString("en-US")} bytes` : "size unknown");
  return (
    <div className="diagram">
      <div className="lane">
        <h4>💻 Client</h4>
        {box("keygen")}
        <div className="gap"></div>
        {box("decaps")}
      </div>
      <div className="wires">
        <div className="msg"><span>Message 1: <b className="mono">ek</b> · {bytes(ek)}</span><div className="arrow r"></div></div>
        <div className="msg"><div className="arrow l"></div><span>Message 2: <b className="mono">c</b> · {bytes(c)}</span></div>
        <div className="msg"><span>Message 3: confirmation · {bytes(confirm)}</span><div className="arrow r"></div>
          <span className="note">{confirm.what}</span></div>
        <div className="success">Success condition: <b>same K on both sides</b></div>
      </div>
      <div className="lane">
        <h4>🖥️ Server</h4>
        <div className="gap small"></div>
        {box("encaps")}
        <div className="gap"></div>
      </div>
    </div>
  );
}

function Progress({ job }) {
  const total = job.per_condition;
  const pct = total ? Math.min(100, Math.round((job.done / total) * 100)) : 0;
  const reportLink = () => {
    const [first, second] = job.saved;
    const target = second ? `id=${encodeURIComponent(second)}&compare=${encodeURIComponent(first)}`
                          : `id=${encodeURIComponent(first)}`;
    window.location.hash = `4?${target}`;
  };
  return (
    <div className="progress card">
      <div className="progress-head">
        {job.state === "running" && <>Condition {job.condition_index + 1} of {job.conditions.length}: <b>{job.condition}</b></>}
        {job.state === "done" && <span className="chip c-ok">✓ Finished in {job.seconds.toFixed(0)} s</span>}
        {job.state === "failed" && <span className="chip c-bad">✗ Stopped</span>}
      </div>
      {job.state === "running" && (
        <>
          <div className="bar"><span style={{ width: `${pct}%` }}></span></div>
          <div className="note">{job.done} of {total} exchanges ({job.warmup} warm-up + {job.trials} trials)</div>
        </>
      )}
      {job.error && <div className="err">{job.error}</div>}
      {job.log.length > 0 && <pre className="log">{job.log.slice(-5).join("\n")}</pre>}
      {job.state === "done" && (
        <button className="btn sec" onClick={reportLink}>
          Open the result in Report &amp; compare{job.saved.length > 1 ? " (with the baseline)" : ""}</button>
      )}
    </div>
  );
}
