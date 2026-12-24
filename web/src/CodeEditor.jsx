// A code editor for .cdsl files: CodeMirror 6 with cdsl colours and the compiler's error marked.
// React does not draw the editor itself; it creates a CodeMirror "view" once inside a <div> and
// then tells it about changes (new text, a new error, a line to jump to).
import { useEffect, useRef } from "react";
import { basicSetup } from "codemirror";
import { EditorState } from "@codemirror/state";
import { EditorView } from "@codemirror/view";
import { HighlightStyle, StreamLanguage, syntaxHighlighting } from "@codemirror/language";
import { lintGutter, setDiagnostics } from "@codemirror/lint";
import { tags } from "@lezer/highlight";

// The words of the language, from Sean's grammar (src/cipherlab/frontend/grammar.lark).
const KEYWORDS = new Set(["algorithm", "kind", "parameter_set", "input", "output", "type", "fn", "const",
                          "let", "for", "while", "in", "if", "else", "return"]);
const BUILTINS = new Set(["join", "split", "join_le", "split_le", "reverse", "zero",
                          "sha3_256", "sha3_512", "shake128", "shake256"]);

// A very small tokenizer: enough to colour the text, not to check it (the compiler does that).
const cdsl = StreamLanguage.define({
  token(stream) {
    if (stream.eatSpace()) return null;
    if (stream.match("#")) { stream.skipToEnd(); return "comment"; }
    if (stream.match(/^"(?:[^"\\]|\\.)*"?/)) return "string";
    if (stream.match(/^0x[0-9a-fA-F_]+/) || stream.match(/^0b[01_]+/) || stream.match(/^[0-9][0-9_]*/)) return "number";
    if (stream.match(/^\[[0-9A-Z_]*\]/)) return "typeName";            // [32], [N], [1184]
    if (stream.match(/^[A-Za-z_][A-Za-z0-9_]*/)) {
      const word = stream.current();
      if (KEYWORDS.has(word)) return "keyword";
      if (BUILTINS.has(word)) return "function";
      if (["Bit", "Bytes", "Integer"].includes(word) || /^[A-Z][a-z]/.test(word)) return "typeName";
      return "variableName";
    }
    stream.next();
    return null;
  },
  tokenTable: { function: tags.function(tags.variableName) },
});

// Colours from the mockup.
const colours = HighlightStyle.define([
  { tag: tags.keyword, color: "#7B3FA0", fontWeight: "600" },
  { tag: tags.typeName, color: "#0E7C86" },
  { tag: tags.string, color: "#A3542A" },
  { tag: tags.number, color: "#A3542A" },
  { tag: tags.comment, color: "#8A96A3", fontStyle: "italic" },
  { tag: tags.function(tags.variableName), color: "#1F5FA8" },
]);

const theme = EditorView.theme({
  "&": { height: "100%", fontSize: "13.5px" },
  ".cm-scroller": { fontFamily: 'Consolas, "Cascadia Mono", monospace', lineHeight: "21px" },
  ".cm-gutters": { background: "#FAFBFC", borderRight: "1px solid #DDE3E8", color: "#A7B1BC" },
  ".cm-activeLine": { background: "#F7FAFB" },
  ".cm-activeLineGutter": { background: "#EEF3F5" },
  ".cm-lintRange-error": { backgroundImage: "none", textDecoration: "underline wavy #C0392B", textUnderlineOffset: "3px" },
});

// Where the error is, as a range in the text: from its column to the end of that line.
function errorRange(doc, error) {
  if (!error || !error.line || error.line > doc.lines) return null;
  const line = doc.line(error.line);
  const from = Math.min(line.from + Math.max(0, (error.column || 1) - 1), line.to);
  const to = line.to > from ? line.to : Math.min(from + 1, doc.length);
  return { from, to };
}

export default function CodeEditor({ value, onChange, error, jump }) {
  const host = useRef(null);
  const view = useRef(null);
  const changed = useRef(onChange);
  changed.current = onChange;

  // Create the editor once.
  useEffect(() => {
    view.current = new EditorView({
      parent: host.current,
      state: EditorState.create({
        doc: value,
        extensions: [
          basicSetup, cdsl, syntaxHighlighting(colours), theme, lintGutter(),
          EditorView.updateListener.of((update) => {
            if (update.docChanged) changed.current(update.state.doc.toString());
          }),
        ],
      }),
    });
    return () => view.current.destroy();
  }, []);

  // A different file was opened: replace the whole text.
  useEffect(() => {
    const v = view.current;
    if (v && v.state.doc.toString() !== value) {
      v.dispatch({ changes: { from: 0, to: v.state.doc.length, insert: value } });
    }
  }, [value]);

  // Show the compiler's error (or clear it).
  useEffect(() => {
    const v = view.current;
    if (!v) return;
    const range = errorRange(v.state.doc, error);
    v.dispatch(setDiagnostics(v.state, range ? [{ ...range, severity: "error", message: error.message }] : []));
  }, [error, value]);

  // Jump to a line (clicking an operation or an error).
  useEffect(() => {
    const v = view.current;
    if (!v || !jump || !jump.line || jump.line > v.state.doc.lines) return;
    const line = v.state.doc.line(jump.line);
    v.dispatch({ selection: { anchor: line.from }, effects: EditorView.scrollIntoView(line.from, { y: "center" }) });
    v.focus();
  }, [jump]);

  return <div className="code-editor" ref={host}></div>;
}
