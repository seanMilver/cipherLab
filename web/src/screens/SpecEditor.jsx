// Screen 1 · Spec editor (FR-01, FR-02, FR-03).
// Left: spec files, the algorithm blocks the compiler found, the constants.
// Middle: the editor and the compiler's problems (checked about half a second after you stop typing).
// Right: quick run of one block, and saving a version.
import { useEffect, useMemo, useRef, useState } from "react";
import { getJSON, postJSON } from "../api.js";
import CodeEditor from "../CodeEditor.jsx";

const DEFAULT_SPEC = "examples/ml_kem/ml_kem_768.cdsl";

const signature = (a) =>
  `(${a.inputs.map((f) => f.name).join(", ")}) → ${a.outputs.map((f) => f.name).join(", ")}`;

function randomHex(bytes) {
  const values = new Uint8Array(bytes);
  crypto.getRandomValues(values);
  return [...values].map((b) => b.toString(16).padStart(2, "0")).join("");
}

const cleanHex = (text) => text.replace(/\s+/g, "").toLowerCase();

export default function SpecEditor() {
  const [files, setFiles] = useState([]);
  const [file, setFile] = useState(null);         // {path, source, sha256, versions, saved_version}
  const [text, setText] = useState("");
  const [check, setCheck] = useState(null);       // what the compiler said about `text`
  const [jump, setJump] = useState(null);
  const [error, setError] = useState(null);
  const [saving, setSaving] = useState(false);

  const loadFiles = () => getJSON("/api/specs").then(setFiles, (e) => setError(e.message));
  useEffect(() => {
    loadFiles();
    open(DEFAULT_SPEC);
  }, []);

  async function open(path) {
    if (file && text !== file.source && !window.confirm("This spec has changes that are not saved. Open another one anyway?")) return;
    try {
      const data = await getJSON(`/api/spec?path=${encodeURIComponent(path)}`);
      setFile(data);
      setText(data.source);
      setError(null);
    } catch (e) {
      setError(e.message);
    }
  }

  // Ask the compiler about the text, 500 ms after the last key press.
  useEffect(() => {
    if (!file) return;
    const timer = setTimeout(() => {
      postJSON("/api/spec/check", { source: text }).then(setCheck, (e) => setError(e.message));
    }, 500);
    return () => clearTimeout(timer);
  }, [text, file]);

  async function save() {
    setSaving(true);
    try {
      const data = await postJSON("/api/spec/save", { path: file.path, source: text });
      setFile(data);
      loadFiles();
      setError(null);
    } catch (e) {
      setError(e.message);
    } finally {
      setSaving(false);
    }
  }

  async function newSpec() {
    const name = window.prompt("Name of the new spec (letters, digits and _), for example MyHash:");
    if (!name) return;
    try {
      const data = await postJSON(`/api/spec/new?name=${encodeURIComponent(name)}`, {});
      await loadFiles();
      setFile(data);
      setText(data.source);
    } catch (e) {
      setError(e.message);
    }
  }

  // Screen 2's "Open in editor" comes here with #1?block=Decaps: jump to that block once.
  const askedBlock = useRef(new URLSearchParams(window.location.hash.split("?")[1] || "").get("block"));
  useEffect(() => {
    if (!askedBlock.current || !check || !check.ok) return;
    const found = check.algorithms.find((a) => a.name === askedBlock.current);
    if (found) setJump({ line: found.line, at: Date.now() });
    askedBlock.current = null;
  }, [check]);

  const changed = file && text !== file.source;
  const problem = check && !check.ok ? check.error : null;
  const latest = file && file.versions.length ? file.versions[file.versions.length - 1].version : null;

  return (
    <div className="editor-screen">
      <div className="card side">
        <h3>SPEC FILES</h3>
        <div className="list">
          {files.map((f) => (
            <button key={f.path} className={`li ${file && f.path === file.path ? "on" : ""}`} onClick={() => open(f.path)}
                    title={f.path}>
              <span>{f.name}</span>
              <small>{file && f.path === file.path && changed ? "unsaved" : f.version ? `v${f.version}` : ""}</small>
            </button>
          ))}
          <div className="sect">ALGORITHM BLOCKS IN THIS SPEC</div>
          {check && check.ok && check.algorithms.map((a) => (
            <button key={a.name} className="li" onClick={() => setJump({ line: a.line, at: Date.now() })}
                    title={`line ${a.line}`}>
              <span className="fn mono">{a.name}</span><small>{signature(a)}</small>
            </button>
          ))}
          {problem && <div className="li note">Fix the error to see the blocks.</div>}
          {check && check.ok && check.constants.some((c) => c.value !== null) && (
            <>
              <div className="sect">CONSTANTS</div>
              <div className="li mono">{check.constants.filter((c) => c.value !== null).map((c) => `${c.name} = ${c.value}`).join(", ")}</div>
            </>
          )}
        </div>
        <div className="side-foot">
          <button className="btn sec" onClick={newSpec}>New spec</button>
        </div>
      </div>

      <div className="card middle">
        <div className="tabs">
          <div className="tab on">{file ? file.path.split("/").pop() : "…"}{changed ? " ●" : ""}</div>
          <span className="sp"></span>
          {file && <span className="note path">{file.path}</span>}
        </div>
        <div className="editor-host">
          {file && <CodeEditor value={file.source} onChange={setText} error={problem} jump={jump} />}
        </div>
        <div className="problems">
          <h3>
            PROBLEMS
            {problem ? <span className="chip c-bad">1 error</span>
                     : check ? <span className="chip c-ok">✓ No problems</span> : null}
            <span className="sp"></span>
            <span className="note">
              {!check ? "Checking…"
                : problem ? `Compilation stopped at the ${problem.stage === "syntax" ? "syntax check (parser)" : "meaning check (types and names)"}`
                : `Compiled in ${(check.seconds * 1000).toFixed(0)} ms · ${check.algorithms.length} algorithm blocks`}
            </span>
          </h3>
          {problem && (
            <button className="err problem" onClick={() => setJump({ line: problem.line, at: Date.now() })}>
              <b>{problem.kind}:</b> {problem.message}
              <div className="loc">
                {problem.line ? `Line ${problem.line}, column ${problem.column}` : "No position given"} · {file.path}
                {problem.line && " · click to go there"}
              </div>
            </button>
          )}
        </div>
      </div>

      <div className="card side right">
        <QuickRun check={check} source={text} />
        <div className="side-foot column">
          {error && <div className="err">{error}</div>}
          <button className="btn big" onClick={save} disabled={!file || !changed || !!problem || saving || !check}>
            {saving ? "Saving…" : "Save version"}</button>
          <span className="note">
            {problem ? "Fix the error before saving: screens 2 and 3 test this file."
              : changed ? "Not saved yet."
              : file && file.saved_version ? `Saved as version ${file.saved_version}.`
              : "Saving keeps a numbered copy of every version."}
          </span>
          {file && (
            <span className="note mono">
              {latest ? `latest v${latest}` : "no versions yet"} · sha256 {(check && check.sha256 || file.sha256).slice(0, 12)}
            </span>
          )}
        </div>
      </div>
    </div>
  );
}

// Run one block on inputs you type (hex) or fill at random; outputs are remembered by name, so
// KeyGen's ek can be used as Encaps' ek, and so on.
function QuickRun({ check, source }) {
  const blocks = check && check.ok ? check.algorithms : [];
  const [chosen, setChosen] = useState("");
  const [inputs, setInputs] = useState({});
  const [result, setResult] = useState(null);
  const [running, setRunning] = useState(false);
  const remembered = useRef({});                 // output name -> hex, from earlier runs

  const block = useMemo(() => blocks.find((a) => a.name === chosen) || blocks[0], [blocks, chosen]);

  useEffect(() => {
    // Keep what was typed for inputs with the same name; fill the others from earlier outputs.
    if (!block) return;
    setInputs((old) => Object.fromEntries(block.inputs.map((f) => [f.name, old[f.name] ?? remembered.current[f.name] ?? ""])));
  }, [block && block.name, check && check.sha256]);

  if (!block) {
    return (
      <>
        <h3>QUICK RUN</h3>
        <div className="content note">{check ? "Fix the error before running." : "Checking the spec…"}</div>
      </>
    );
  }

  const sizeOf = (f) => cleanHex(inputs[f.name] || "").length / 2;
  const wrongSize = block.inputs.filter((f) => f.bytes !== null && sizeOf(f) !== f.bytes);
  const notHex = block.inputs.filter((f) => !/^[0-9a-f]*$/.test(cleanHex(inputs[f.name] || "")));

  async function run() {
    setRunning(true);
    setResult(null);
    try {
      const data = await postJSON("/api/spec/run", {
        source, algorithm: block.name,
        inputs: Object.fromEntries(block.inputs.map((f) => [f.name, cleanHex(inputs[f.name] || "")])),
      });
      setResult(data);
      if (data.ok) Object.assign(remembered.current, data.outputs);
    } catch (e) {
      setResult({ ok: false, error: e.message });
    } finally {
      setRunning(false);
    }
  }

  const fillRandom = () =>
    setInputs((old) => ({ ...old, ...Object.fromEntries(block.inputs.filter((f) => f.bytes).map((f) => [f.name, randomHex(f.bytes)])) }));
  const fillRemembered = () =>
    setInputs((old) => ({ ...old, ...Object.fromEntries(block.inputs.filter((f) => remembered.current[f.name]).map((f) => [f.name, remembered.current[f.name]])) }));
  const canRemember = block.inputs.some((f) => remembered.current[f.name]);

  return (
    <>
      <h3>QUICK RUN</h3>
      <div className="content form quick">
        <label className="field">Algorithm block
          <select className="input" value={block.name} onChange={(e) => { setChosen(e.target.value); setResult(null); }}>
            {blocks.map((a) => <option key={a.name} value={a.name}>{a.name} {signature(a)}</option>)}
          </select>
        </label>
        {block.inputs.map((f) => (
          <label key={f.name} className="field">
            <span className="slider-head">
              <span>Input <code>{f.name}</code> <span className="mono">{f.type}</span> (hex)</span>
              <b className={f.bytes !== null && sizeOf(f) !== f.bytes ? "warn-text" : ""}>
                {sizeOf(f)}{f.bytes !== null ? ` / ${f.bytes}` : ""} bytes</b>
            </span>
            <textarea className="input hexin" rows={f.bytes && f.bytes > 64 ? 3 : 2} spellCheck={false}
                      value={inputs[f.name] || ""} onChange={(e) => setInputs({ ...inputs, [f.name]: e.target.value })} />
          </label>
        ))}
        <div className="buttons">
          <button className="btn sec" onClick={fillRandom} disabled={!block.inputs.some((f) => f.bytes)}>Random inputs</button>
          <button className="btn sec" onClick={fillRemembered} disabled={!canRemember}
                  title="Use outputs of earlier runs with the same name, e.g. KeyGen's ek for Encaps">Use earlier outputs</button>
        </div>
        <button className="btn big" onClick={run} disabled={running || wrongSize.length > 0 || notHex.length > 0}>
          {running ? "Running…" : "▶ Run"}</button>
        <span className="note">
          {notHex.length ? `Only hexadecimal digits in ${notHex.map((f) => f.name).join(", ")}.`
            : wrongSize.length ? `Wrong size: ${wrongSize.map((f) => `${f.name} needs ${f.bytes} bytes`).join(", ")}.`
            : "Runs in a separate process, stopped after 30 s. Nothing is saved."}
        </span>
        {result && (result.ok ? (
          <div className="outputs">
            <span className="chip c-ok">✓ Ran in {(result.seconds * 1000).toFixed(1)} ms</span>
            {Object.entries(result.outputs).map(([name, hex]) => (
              <label key={name} className="field">
                <span className="slider-head"><span>Output <code>{name}</code></span><b>{hex.length / 2} bytes</b></span>
                <textarea className="input hexin" readOnly rows={hex.length > 128 ? 3 : 2} value={hex} />
              </label>
            ))}
          </div>
        ) : <div className="err">{result.error}</div>)}
      </div>
    </>
  );
}
