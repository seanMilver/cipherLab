// Help: the guides in docs/ (GET /api/help), shown as they are in the repository, so the GUI and
// the repository never disagree. The pages are our own files, written in Markdown.
import { useEffect, useMemo, useRef, useState } from "react";
import { marked } from "marked";
import { getJSON } from "../api.js";

const slug = (text) => text.toLowerCase().replace(/<[^>]+>/g, "").replace(/[^\w]+/g, "-").replace(/^-|-$/g, "");

// Headings get ids (for the contents list); code blocks get a Copy button.
function render(markdown) {
  const renderer = new marked.Renderer();
  renderer.heading = ({ tokens, depth }) => {
    const text = marked.Parser.parseInline(tokens);
    return `<h${depth} id="${slug(text)}">${text}</h${depth}>`;
  };
  renderer.code = ({ text, lang }) => {
    const safe = text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    const label = lang === "cdsl-error" ? `<span class="code-tag bad">gives an error</span>`
      : lang === "cdsl" ? `<span class="code-tag">cipherLab</span>` : "";
    return `<div class="code-wrap">${label}<button class="btn sec copy">Copy</button><pre><code>${safe}</code></pre></div>`;
  };
  return marked.parse(markdown, { renderer, gfm: true });
}

const pageFromAddress = () => new URLSearchParams(window.location.hash.split("?")[1] || "").get("page");

export default function Help() {
  const [pages, setPages] = useState([]);
  const [name, setName] = useState(pageFromAddress() || "using-the-gui");
  const [page, setPage] = useState(null);
  const [error, setError] = useState(null);
  const body = useRef(null);

  useEffect(() => { getJSON("/api/help").then(setPages, (e) => setError(e.message)); }, []);
  useEffect(() => {
    setPage(null);
    getJSON(`/api/help/${name}`).then(setPage, (e) => setError(e.message));
    window.history.replaceState(null, "", `#help?page=${name}`);
  }, [name]);

  const html = useMemo(() => (page ? render(page.markdown) : ""), [page]);
  const contents = useMemo(() => [...html.matchAll(/<h2 id="([^"]+)">(.*?)<\/h2>/g)]
    .map(([, id, text]) => ({ id, text: text.replace(/<[^>]+>/g, "") })), [html]);

  useEffect(() => { if (body.current) body.current.scrollTop = 0; }, [html]);

  // Copy buttons, and links between the help pages (for example dsl-spec.md).
  const onClick = (event) => {
    const button = event.target.closest("button.copy");
    if (button) {
      navigator.clipboard.writeText(button.parentElement.querySelector("code").textContent)
        .then(() => { button.textContent = "Copied"; setTimeout(() => { button.textContent = "Copy"; }, 1500); });
      return;
    }
    const link = event.target.closest("a[href]");
    if (!link) return;
    const href = link.getAttribute("href");
    const target = pages.find((p) => href.endsWith(`${p.name}.md`));
    if (target) { event.preventDefault(); setName(target.name); }
    else if (href.startsWith("#")) {
      event.preventDefault();
      body.current.querySelector(`[id="${href.slice(1)}"]`)?.scrollIntoView({ block: "start" });
    } else if (!href.startsWith("http")) {
      event.preventDefault();   // a file in the repository: show where it is instead of a broken link
      link.title = `In the repository: ${href.replace(/^(\.\.\/)+/, "")}`;
    }
  };

  return (
    <div className="split" style={{ flex: 1, minHeight: 0 }}>
      <div className="card side">
        <h3>HELP</h3>
        <div className="list">
          {pages.map((p) => (
            <button key={p.name} className={`li ${p.name === name ? "on" : ""}`} onClick={() => setName(p.name)}>
              {p.title}
            </button>
          ))}
          {contents.length > 0 && <div className="sect">ON THIS PAGE</div>}
          {contents.map((c) => (
            <button key={c.id} className="li toc"
                    onClick={() => body.current.querySelector(`[id="${c.id}"]`)?.scrollIntoView({ block: "start" })}>
              {c.text}
            </button>
          ))}
        </div>
      </div>
      <div className="card" style={{ flex: 1, minWidth: 0 }}>
        <h3>{page ? page.title.toUpperCase() : "…"}<span className="sp"></span>
          {page && <span className="note">from <code>{page.file}</code> in the repository</span>}</h3>
        {error && <div className="err">{error}</div>}
        <div className="scroll help-body" ref={body} onClick={onClick} dangerouslySetInnerHTML={{ __html: html }} />
      </div>
    </div>
  );
}
