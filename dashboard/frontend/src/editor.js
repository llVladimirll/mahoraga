// The YAML editor (CodeMirror 6), mounted in a shadow root.
//
// Why a shadow root: CodeMirror styles itself by injecting <style> elements, which the page's CSP
// (style-src 'self', no nonce, no 'unsafe-inline') would block. Inside a shadow root it adopts constructable
// stylesheets instead, which the policy allows, so the CSP does not have to be loosened for the editor.
// Colours come from the page's CSS variables (they inherit into the shadow tree), so both themes just work.

import { defaultKeymap, history, historyKeymap } from '@codemirror/commands';
import { yaml } from '@codemirror/lang-yaml';
import { HighlightStyle, bracketMatching, syntaxHighlighting } from '@codemirror/language';
import { lintGutter, setDiagnostics } from '@codemirror/lint';
import { EditorState } from '@codemirror/state';
import { EditorView, drawSelection, highlightActiveLine, highlightActiveLineGutter, keymap, lineNumbers } from '@codemirror/view';
import { tags } from '@lezer/highlight';
import { lineSpan } from './decoyLogic.js';

const theme = EditorView.theme({
  '&': { color: 'var(--ink)', backgroundColor: 'var(--surface)', fontSize: '13px', border: '1px solid var(--baseline)', borderRadius: '6px' },
  '&.cm-focused': { outline: '2px solid var(--series-1)', outlineOffset: '2px' },
  '.cm-scroller': { fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace', lineHeight: '1.5', minHeight: '320px', maxHeight: '620px' },
  '.cm-content': { caretColor: 'var(--ink)', padding: '8px 0' },
  '.cm-cursor, .cm-dropCursor': { borderLeftColor: 'var(--ink)' },
  '&.cm-focused > .cm-scroller > .cm-selectionLayer .cm-selectionBackground, .cm-selectionBackground, ::selection': { backgroundColor: 'var(--flash)' },
  '.cm-activeLine': { backgroundColor: 'var(--wash)' },
  '.cm-gutters': { backgroundColor: 'var(--wash)', color: 'var(--ink-2)', border: 'none', borderRight: '1px solid var(--border)' },
  '.cm-activeLineGutter': { backgroundColor: 'var(--flash)', color: 'var(--ink)' },
  '.cm-matchingBracket, .cm-nonmatchingBracket': { backgroundColor: 'var(--flash)', outline: '1px solid var(--baseline)' },
  '.cm-tooltip': { backgroundColor: 'var(--surface)', color: 'var(--ink)', border: '1px solid var(--baseline)', borderRadius: '6px' },
  '.cm-diagnostic': { padding: '4px 8px', borderLeft: '4px solid var(--baseline)' },
  '.cm-diagnostic-error': { borderLeftColor: 'var(--critical)' },
  '.cm-diagnostic-warning': { borderLeftColor: 'var(--warning)' },
  '.cm-lintRange-error': { textDecoration: 'underline wavy var(--critical)', textUnderlineOffset: '3px' },
  '.cm-lintRange-warning': { textDecoration: 'underline wavy var(--warning)', textUnderlineOffset: '3px' },
});

// Colour only where it helps; the text is readable without it.
const highlight = HighlightStyle.define([
  { tag: [tags.propertyName, tags.definition(tags.propertyName)], color: 'var(--series-1)', fontWeight: '600' },
  { tag: [tags.comment, tags.lineComment], color: 'var(--ink-2)', fontStyle: 'italic' },
  { tag: [tags.number, tags.bool, tags.null, tags.atom], fontWeight: '600' },
  { tag: [tags.meta, tags.separator, tags.punctuation], color: 'var(--ink-2)' },
]);

/**
 * Mount an editor in `host`. `onChange(text)` is called for the user's edits only, never for `setText`.
 * Returns `{ getText, setText, setIssues, focusLine, destroy }`.
 */
export function createEditor(host, { text, onChange, label }) {
  const root = host.attachShadow({ mode: 'open' });
  const mount = document.createElement('div');
  root.append(mount);
  let quiet = false;
  let current = text;

  const view = new EditorView({
    parent: mount,
    state: EditorState.create({
      doc: text,
      extensions: [
        lineNumbers(), highlightActiveLineGutter(), highlightActiveLine(), drawSelection(), history(), bracketMatching(), lintGutter(),
        // No Tab binding on purpose: Tab must keep moving focus along, or a keyboard user is trapped in the editor.
        keymap.of([...defaultKeymap, ...historyKeymap]),
        yaml(), syntaxHighlighting(highlight), theme,
        EditorView.contentAttributes.of({ 'aria-label': label, spellcheck: 'false', autocapitalize: 'off', autocorrect: 'off' }),
        EditorView.updateListener.of((update) => {
          if (!update.docChanged) return;
          current = update.state.doc.toString();
          if (!quiet) onChange(current);
        }),
      ],
    }),
  });

  return {
    getText: () => current,
    setText(next) {
      if (next === current) return;
      quiet = true;
      view.dispatch({ changes: { from: 0, to: view.state.doc.length, insert: next } });
      quiet = false;
    },
    /** Underline each issue that has a line; the ones without a line are shown only in the problem list. */
    setIssues(issues) {
      const doc = view.state.doc.toString();
      const marks = issues.filter((issue) => issue.line).map((issue) => {
        const { from, to } = lineSpan(doc, issue.line);
        return { from, to: Math.max(to, from), severity: issue.severity || 'error', message: issue.message, source: issue.kind };
      });
      view.dispatch(setDiagnostics(view.state, marks));
    },
    focusLine(line) {
      const { from } = lineSpan(view.state.doc.toString(), line);
      view.dispatch({ selection: { anchor: from }, effects: EditorView.scrollIntoView(from, { y: 'center' }) });
      view.focus();
    },
    destroy: () => view.destroy(),
  };
}
