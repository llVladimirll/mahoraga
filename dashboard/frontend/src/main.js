// Boot: find out whether we are logged in, show the login page or the app, and switch views by URL hash.

import './style.css';
import { api, AuthError, setAuthLostHandler } from './api.js';
import { h } from './dom.js';
import { mountLogin } from './views/login.js';
import { mountDecoy } from './views/decoy.js';
import { mountMonitor } from './views/monitor.js';
import { mountWheel } from './views/wheel.js';

const app = document.getElementById('app');
const ROUTES = [
  { hash: '#/', label: 'Monitor', title: 'Monitor', mount: mountMonitor },
  { hash: '#/wheel', label: 'Wheel', title: 'The Wheel', mount: mountWheel },
  { hash: '#/decoy', label: 'Decoy', title: 'Decoy', mount: mountDecoy },
];
const THEMES = ['auto', 'light', 'dark'];

let view = null;
let shell = null;

function applyTheme(theme) {
  if (theme === 'auto') delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = theme;
}
applyTheme(localStorage.getItem('mahoraga.theme') || 'auto');

function unmountAll() {
  if (view) view.unmount();
  view = null;
  shell = null;
  app.replaceChildren();
}

function showLogin() {
  unmountAll();
  view = mountLogin(app, showApp);
}

function currentRoute() {
  return ROUTES.find((r) => r.hash === (location.hash || '#/')) || ROUTES[0];
}

function renderRoute() {
  if (!shell) return;
  if (view) view.unmount();
  const route = currentRoute();
  document.title = `${route.title} · Mahoraga`;
  shell.links.forEach((link) => (link.getAttribute('href') === route.hash ? link.setAttribute('aria-current', 'page') : link.removeAttribute('aria-current')));
  view = route.mount(shell.content);
}

function showApp() {
  unmountAll();
  const links = ROUTES.map((r) => h('a', { href: r.hash }, r.label));
  const content = h('main', { id: 'content', tabindex: -1 });
  const themeButton = h('button', { class: 'btn', type: 'button', title: 'Switch between automatic, light and dark', onclick: () => {
    const next = THEMES[(THEMES.indexOf(localStorage.getItem('mahoraga.theme') || 'auto') + 1) % THEMES.length];
    localStorage.setItem('mahoraga.theme', next);
    applyTheme(next);
    themeButton.textContent = `Theme: ${next}`;
  } }, `Theme: ${localStorage.getItem('mahoraga.theme') || 'auto'}`);
  const signOut = h('button', { class: 'btn', type: 'button', onclick: async () => {
    try { await api.logout(); } catch { /* the session is gone either way */ }
    showLogin();
  } }, 'Sign out');
  app.append(
    h('a', { class: 'skip', href: '#content' }, 'Skip to the content'),
    h('header', { class: 'topbar' }, h('span', { class: 'brand' }, 'Mahoraga'), h('nav', { 'aria-label': 'Pages' }, links), h('div', { class: 'topbar-end' }, themeButton, signOut)),
    content);
  shell = { links, content };
  renderRoute();
}

window.addEventListener('hashchange', renderRoute);
setAuthLostHandler(showLogin);

(async function boot() {
  try {
    await api.me();
    showApp();
  } catch (error) {
    if (error instanceof AuthError) showLogin();
    else app.replaceChildren(h('p', { class: 'banner' }, 'Cannot reach the dashboard service.'));
  }
}());
