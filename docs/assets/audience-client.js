// Restricted public-page measurement. No cookies, visitor IDs, queues or retries.
// The server accepts only its own site/path/referrer allowlists.
export function createAudienceMeasurement(config, environment = globalThis.window) {
  const endpoint = 'https://audience.brontolotto.observer/collect';
  const paths = new Set(config.paths);
  const preference = `audience:${config.site}:disabled`;
  const pending = new Set();
  const controls = new Map();
  let lastPath = null;
  let storageFailed = false;
  let stopped = false;

  function state() {
    if (stopped || !config.enabled || !environment || !config.origins.includes(environment.location.origin)) {
      return 'inactive';
    }
    const nav = environment.navigator;
    if (nav.doNotTrack === '1' || environment.doNotTrack === '1' || nav.globalPrivacyControl === true) {
      return 'browser';
    }
    if (config.suppressed?.()) return 'inactive';
    if (storageFailed) return 'storage';
    try {
      return environment.localStorage.getItem(preference) === '1' ? 'disabled' : 'active';
    } catch {
      return 'storage';
    }
  }

  function abortPending() {
    for (const controller of pending) controller.abort();
    pending.clear();
  }

  function refreshControls() {
    const current = state();
    for (const [host, value] of controls) {
      if (!host.isConnected) {
        controls.delete(host);
        continue;
      }
      value.status.textContent = value.labels[current];
      value.button.textContent = current === 'disabled' ? value.labels.enable : value.labels.disable;
      value.button.hidden = current !== 'active' && current !== 'disabled';
      value.button.setAttribute('aria-pressed', String(current === 'disabled'));
    }
  }

  function setDisabled(disabled) {
    // Cancel first: a storage write failure must never leave a pending observation.
    if (disabled) abortPending();
    try {
      if (disabled) environment.localStorage.setItem(preference, '1');
      else environment.localStorage.removeItem(preference);
    } catch {
      storageFailed = true;
      abortPending();
    }
    refreshControls();
  }

  function onStorage(event) {
    if (event.key !== preference && event.key !== null) return;
    if (state() !== 'active') abortPending();
    refreshControls();
  }

  function approvedReferrer() {
    try {
      const host = new URL(environment.document.referrer).hostname.toLowerCase();
      return config.referrers.includes(host) && host !== environment.location.hostname ? host : null;
    } catch {
      return null;
    }
  }
  const referrer = config.enabled && environment ? approvedReferrer() : null;

  function pageview(path) {
    refreshControls();
    // Callers supply a public route after commit; the current URL must match it.
    if (!paths.has(path) || path !== environment?.location.pathname) {
      lastPath = null;
      abortPending();
      return false;
    }
    if (lastPath === path) return false;
    lastPath = path;
    if (state() !== 'active') return false;
    const body = new URLSearchParams({ site: config.site, path });
    if (referrer) body.set('referrer', referrer);
    const controller = new AbortController();
    pending.add(controller);
    try {
      Promise.resolve(
        environment.fetch(endpoint, {
          method: 'POST',
          body,
          credentials: 'omit',
          referrerPolicy: 'no-referrer',
          cache: 'no-store',
          keepalive: true,
          signal: controller.signal,
        }),
      )
        .catch(() => {})
        .finally(() => pending.delete(controller));
    } catch {
      pending.delete(controller);
    }
    return true;
  }

  function attachControl(host, labels) {
    if (!host || !config.enabled || controls.has(host)) return;
    const doc = environment.document;
    const status = doc.createElement('span');
    const button = doc.createElement('button');
    const wrapper = doc.createElement('span');
    wrapper.className = 'audience-control';
    status.setAttribute('role', 'status');
    button.type = 'button';
    button.addEventListener('click', () => {
      const current = state();
      if (current === 'active' || current === 'disabled') setDisabled(current === 'active');
    });
    wrapper.append(status, doc.createTextNode(' '), button);
    host.append(wrapper);
    controls.set(host, { status, button, labels });
    refreshControls();
  }

  if (config.enabled && environment) environment.addEventListener('storage', onStorage);
  return {
    state,
    pageview,
    attachControl,
    setDisabled,
    destroy() {
      stopped = true;
      abortPending();
      environment?.removeEventListener('storage', onStorage);
      refreshControls();
    },
  };
}

export const AUDIENCE_LABELS = Object.freeze({
  active: 'Basic page statistics are on.',
  disabled: 'Statistics are off in this browser.',
  browser: 'Statistics are off because of your browser privacy preference.',
  storage: 'Statistics are off because your preference cannot be saved.',
  inactive: 'Statistics are not active on this page.',
  disable: 'Turn off statistics',
  enable: 'Turn on statistics',
});
