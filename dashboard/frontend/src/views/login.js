// The login page. The password never leaves this form except in the login request.

import { api, ApiError } from '../api.js';
import { h } from '../dom.js';

export function mountLogin(root, onSuccess) {
  const error = h('p', { class: 'form-error', role: 'alert', hidden: true });
  const input = h('input', { type: 'password', id: 'password', name: 'password', autocomplete: 'current-password', required: true, maxlength: 256, autofocus: true });
  const button = h('button', { class: 'btn primary', type: 'submit' }, 'Sign in');

  async function submit(event) {
    event.preventDefault();
    button.disabled = true;
    error.hidden = true;
    try {
      await api.login(input.value);
      input.value = '';
      onSuccess();
    } catch (failure) {
      error.hidden = false;
      if (failure instanceof ApiError && failure.status === 429) {
        error.textContent = `Too many attempts. Try again in ${failure.retryAfter || 'a few'} seconds.`;
      } else if (failure instanceof ApiError && failure.status === 401) {
        error.textContent = 'That password is not right.';
      } else {
        error.textContent = failure instanceof ApiError ? `Could not sign in: ${failure.message}` : 'Could not sign in.';
      }
      input.select();
    } finally {
      button.disabled = false;
    }
  }

  root.append(h('main', { class: 'login' }, h('form', { class: 'card login-card', onsubmit: submit },
    h('h1', {}, 'Mahoraga'), h('p', { class: 'muted' }, 'Sign in to the dashboard.'),
    h('label', { for: 'password' }, 'Password'), input, error, button)));
  input.focus();
  return { unmount: () => root.replaceChildren() };
}
