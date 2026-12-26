// Talking to the dashboard API. The session cookie is HttpOnly (this code never sees it); the CSRF token comes
// from the login response and goes on every request that changes something.

export class AuthError extends Error {}
export class ApiError extends Error {
  constructor(message, status, retryAfter, detail) {
    super(message);
    this.status = status;
    this.retryAfter = retryAfter;
    this.detail = detail; // the service's structured answer (a 422 report, a 409 with the current version), if it sent one
  }
}

let csrf = null;
let onAuthLost = () => {};

export const setAuthLostHandler = (fn) => { onAuthLost = fn; };
export const setCsrf = (token) => { csrf = token; };

async function request(path, { method = 'GET', body } = {}) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (method !== 'GET' && csrf) headers['X-CSRF-Token'] = csrf;
  let response;
  try {
    response = await fetch(path, { method, headers, credentials: 'same-origin', body: body === undefined ? undefined : JSON.stringify(body) });
  } catch {
    throw new ApiError('cannot reach the dashboard', 0);
  }
  if (response.status === 401 && path !== '/api/login') {
    csrf = null;
    onAuthLost();
    throw new AuthError('login required');
  }
  if (!response.ok) {
    let detail = response.statusText;
    try { detail = (await response.json()).detail || detail; } catch { /* not JSON */ }
    const text = typeof detail === 'string' ? detail : (detail && typeof detail.message === 'string' ? detail.message : 'request failed');
    throw new ApiError(text, response.status, response.headers.get('Retry-After'), typeof detail === 'object' ? detail : undefined);
  }
  return response.json();
}

const query = (params) => {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) if (value !== undefined && value !== null && value !== '') search.set(key, value);
  const text = search.toString();
  return text ? `?${text}` : '';
};

export const api = {
  async me() {
    const { csrf: token } = await request('/api/me');
    csrf = token;
  },
  async login(password) {
    const { csrf: token } = await request('/api/login', { method: 'POST', body: { password } });
    csrf = token;
  },
  async logout() {
    await request('/api/logout', { method: 'POST' });
    csrf = null;
  },
  attacks: (params = {}) => request(`/api/attacks${query(params)}`),
  stats: (window) => request(`/api/stats${query({ window })}`),
  decoyHits: () => request('/api/decoy-hits'),
  awareness: () => request('/api/awareness'),
  wheel: () => request('/api/wheel'),

  // "Mark as normal": the server looks the pattern up from the attack row, so only a row id is ever sent.
  exemptions: () => request('/api/exemptions'),
  exempt: (attackId, days, note) => request('/api/exemptions', { method: 'POST', body: { attack_id: attackId, days, note } }),
  unexempt: (fingerprint) => request(`/api/exemptions/${encodeURIComponent(fingerprint)}`, { method: 'DELETE' }),

  // The decoy definition: read, check, preview, save and roll back. Everything that changes anything needs the CSRF token.
  decoyDefinition: () => request('/api/decoy/definition'),
  decoySchema: () => request('/api/decoy/schema'),
  decoyValidate: (text) => request('/api/decoy/validate', { method: 'POST', body: { text } }),
  decoyPreview: (text, method, path) => request('/api/decoy/preview', { method: 'POST', body: { text, method, path } }),
  decoySave: (text, note, baseVersion) => request('/api/decoy/definition', { method: 'POST', body: { text, note, base_version: baseVersion } }),
  decoyVersion: (version) => request(`/api/decoy/versions/${encodeURIComponent(version)}`),
  decoyRollback: (version, baseVersion) => request('/api/decoy/rollback', { method: 'POST', body: { version, base_version: baseVersion } }),
  decoyToForm: (text) => request('/api/decoy/to-form', { method: 'POST', body: { text } }),
  decoyToYaml: (document) => request('/api/decoy/to-yaml', { method: 'POST', body: { document } }),
};
