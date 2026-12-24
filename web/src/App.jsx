// The frame around the four screens: top bar with the steps, the current screen, status bar.
import { useEffect, useState } from "react";
import { getJSON } from "./api.js";
import SpecEditor from "./screens/SpecEditor.jsx";
import ReferenceTests from "./screens/ReferenceTests.jsx";
import NetworkExperiment from "./screens/NetworkExperiment.jsx";
import Results from "./screens/Results.jsx";
import Help from "./screens/Help.jsx";

const SCREENS = [
  { n: 1, title: "Spec editor", Screen: SpecEditor },
  { n: 2, title: "Reference tests", Screen: ReferenceTests },
  { n: 3, title: "Network experiment", Screen: NetworkExperiment },
  { n: 4, title: "Results", Screen: Results },
];

// The screen number lives in the address (#1 .. #4, or #help), so reloading the page or the
// browser's Back button keeps you on the same screen. A screen may add "?..." of its own.
const HELP = 0;
function screenFromAddress() {
  if (window.location.hash.startsWith("#help")) return HELP;
  const n = parseInt(window.location.hash.slice(1), 10);
  return n >= 1 && n <= SCREENS.length ? n : 1;
}

export default function App() {
  const [current, setCurrent] = useState(screenFromAddress);
  const [info, setInfo] = useState(null);
  const [serverError, setServerError] = useState(null);

  useEffect(() => {
    const onChange = () => setCurrent(screenFromAddress());
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);

  useEffect(() => {
    getJSON("/api/info").then(setInfo, (e) => setServerError(e.message));
  }, []);

  const Screen = current === HELP ? Help : SCREENS[current - 1].Screen;
  return (
    <div className="app">
      <header className="top">
        <div className="logo"><i></i>CipherLab</div>
        <nav className="steps">
          {SCREENS.map(({ n, title }) => (
            <button key={n} className={n === current ? "step cur" : "step"}
                    onClick={() => { window.location.hash = String(n); }}>
              <b>{n}</b>{title}
            </button>
          ))}
        </nav>
        <button className={current === HELP ? "step help cur" : "step help"}
                onClick={() => { window.location.hash = "help"; }} title="How to use CipherLab and write specs">
          <b>?</b>Help
        </button>
        <div className="proj">Project: <strong>{info ? info.project : "…"}</strong></div>
      </header>

      <main className="body">
        <Screen key={current} info={info} />
      </main>

      <footer className="status">
        {serverError
          ? <span><span className="dot off"></span>No connection to the CipherLab server ({serverError})</span>
          : <span><span className="dot"></span>Connected to the local server</span>}
        <span className="sp"></span>
        {info && <span>CipherLab {info.cipherlab} · commit <code>{info.git_commit}</code> · Python {info.python}</span>}
      </footer>
    </div>
  );
}
