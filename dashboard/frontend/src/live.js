// The live feed: one EventSource that reconnects from the last row it saw, so a dropped connection loses
// nothing and shows nothing twice.

const RETRY_MS = [1000, 2000, 5000, 10000];

/**
 * @param {{after: number, onAttack: Function, onAwareness: Function, onStatus: Function, onLost: Function}} handlers
 * @returns {{close: () => void}}
 */
export function connect({ after, onAttack, onAwareness, onStatus, onLost }) {
  let last = after;
  let source = null;
  let timer = null;
  let failures = 0;
  let closed = false;

  const listen = (name, fn) => source.addEventListener(name, (event) => {
    try { fn(JSON.parse(event.data)); } catch { /* one bad event must not stop the feed */ }
  });

  function open() {
    if (closed) return;
    onStatus('connecting');
    source = new EventSource(`/api/stream?after=${last}`);
    source.addEventListener('open', () => { failures = 0; onStatus('live'); });
    listen('attack', (row) => {
      if (row.id <= last) return; // already shown
      last = row.id;
      onAttack(row);
    });
    listen('awareness', onAwareness);
    listen('status', (data) => onStatus(data.database === 'ok' ? 'live' : 'database'));
    source.addEventListener('error', () => {
      source.close();
      onStatus('reconnecting');
      // An expired login looks like any other failure to an EventSource; ask the API which it is.
      Promise.resolve(onLost()).finally(() => {
        if (closed) return;
        timer = setTimeout(open, RETRY_MS[Math.min(failures, RETRY_MS.length - 1)]);
        failures += 1;
      });
    });
  }

  open();
  return {
    close() {
      closed = true;
      clearTimeout(timer);
      if (source) source.close();
    },
  };
}
