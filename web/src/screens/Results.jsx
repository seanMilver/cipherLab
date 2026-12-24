// Screen 4 · Results (FR-08, FR-09): two views of the saved experiments.
//  * Deep dive: one experiment or a few, with tables, charts of every trial and traceability.
//  * Overview: all experiments at once, to see where the differences are.
// The view and the chosen experiments live in the address (#4?view=overview, #4?ids=a,b), so a
// reload keeps them and screen 3 can open its result here.
import { useEffect, useState } from "react";
import { getJSON } from "../api.js";
import DeepDive from "./DeepDive.jsx";
import Overview from "./Overview.jsx";

function fromAddress() {
  const q = new URLSearchParams(window.location.hash.split("?")[1] || "");
  // Older links from screen 3: id=<experiment>&compare=<baseline>; the baseline is the reference.
  const ids = q.get("ids") ? q.get("ids").split(",") : [q.get("compare"), q.get("id")].filter(Boolean);
  return { view: q.get("view") === "overview" ? "overview" : "dive", ids };
}

function toAddress(view, ids) {
  const q = view === "overview" ? "view=overview" : ids.length ? `ids=${ids.map(encodeURIComponent).join(",")}` : "";
  window.history.replaceState(null, "", `#4${q ? "?" + q : ""}`);
}

export default function Results() {
  const [list, setList] = useState(null);
  const [error, setError] = useState(null);
  const [view, setView] = useState(() => fromAddress().view);
  const [ids, setIds] = useState(() => fromAddress().ids);

  useEffect(() => {
    getJSON("/api/experiments").then((items) => {
      setList(items);
      setIds((asked) => {
        const known = asked.filter((id) => items.some((e) => e.id === id));
        return known.length ? known : items.length ? [items[0].id] : [];
      });
    }, (e) => setError(e.message));
  }, []);

  useEffect(() => { if (list) toAddress(view, ids); }, [view, ids, list]);

  // The address changed from outside (Back button, a link): follow it.
  useEffect(() => {
    const follow = () => {
      if (!window.location.hash.startsWith("#4")) return;
      const asked = fromAddress();
      setView(asked.view);
      if (asked.ids.length) setIds(asked.ids);
    };
    window.addEventListener("hashchange", follow);
    return () => window.removeEventListener("hashchange", follow);
  }, []);

  const openDeepDive = (chosen) => { setIds(chosen); setView("dive"); };

  if (error) return <div className="err" style={{ alignSelf: "flex-start" }}>{error}</div>;
  if (!list) return <div className="info" style={{ alignSelf: "flex-start" }}>Loading the saved experiments…</div>;
  if (list.length === 0) {
    return (
      <div className="card" style={{ flex: 1 }}>
        <h3>RESULTS</h3>
        <div className="content">
          <p>No saved experiments yet.</p>
          <p className="note">Run one on screen 3, or from the command line: <code>cipherlab netem --backend dsl</code> or <code>cipherlab demo</code>.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="screen-col long">
      <div className="viewtabs">
        <button className={view === "dive" ? "on" : ""} onClick={() => setView("dive")}>
          <b>Deep dive</b><span>one experiment or a few, in detail</span></button>
        <button className={view === "overview" ? "on" : ""} onClick={() => setView("overview")}>
          <b>Overview</b><span>all {list.length} experiments compared</span></button>
      </div>
      {view === "dive"
        ? <DeepDive list={list} ids={ids} setIds={setIds} />
        : <Overview list={list} openDeepDive={openDeepDive} />}
    </div>
  );
}
