// A tiny element builder. Everything the dashboard shows from the attack log is attacker-controlled text, so
// nothing here can create markup from a string: children are text nodes, attributes are set one by one, and
// event handlers must be functions. There is no innerHTML anywhere in this code base (a test checks).

const SVG_NS = 'http://www.w3.org/2000/svg';
const UNSAFE_URL = /^\s*(javascript|data|vbscript):/i;

function apply(el, attrs = {}) {
  for (const [key, value] of Object.entries(attrs)) {
    if (value === undefined || value === null || value === false) continue;
    if (key.startsWith('on')) {
      if (typeof value !== 'function') throw new TypeError(`${key} must be a function`);
      el.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (key === 'style') {
      Object.assign(el.style, value); // property by property (CSSOM): allowed by the page's CSP, unlike a style attribute
    } else if (key === 'dataset') {
      Object.assign(el.dataset, value);
    } else if ((key === 'href' || key === 'src') && UNSAFE_URL.test(String(value))) {
      throw new TypeError(`unsafe ${key}`);
    } else {
      el.setAttribute(key, value === true ? '' : String(value));
    }
  }
}

function append(el, children) {
  for (const child of children.flat(Infinity)) {
    if (child === undefined || child === null || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

/** HTML element: h('div', {class: 'x'}, 'text', childElement) */
export const h = (tag, attrs, ...children) => {
  const el = document.createElement(tag);
  apply(el, attrs);
  return append(el, children);
};

/** SVG element (needs its own namespace). */
export const s = (tag, attrs, ...children) => {
  const el = document.createElementNS(SVG_NS, tag);
  apply(el, attrs);
  return append(el, children);
};

export const clear = (node) => node.replaceChildren();

/** Add children to `parent`. Unlike the native append, arrays are flattened and null/undefined/false are skipped
 *  (the native one would put the text "null" on the page, and turn an array into "[object HTMLElement]"). */
export const add = (parent, ...children) => append(parent, children);

/** Replace everything in `parent` with `children`, with the same rules as `add`. */
export const fill = (parent, ...children) => {
  parent.replaceChildren();
  return append(parent, children);
};
