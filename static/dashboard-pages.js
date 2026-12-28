(() => {
  'use strict';
  const names = {config: 'Configuration', hdmi: 'HDMI Output', overlay: 'Overlay Editor', 'wasm-store': 'WASM Store', 'sdr-ui': 'SDR UI Editor', 'sdr-info': 'SDR Info', 'display-injection': 'Display Injection', 'console': 'Console Logs'};
  const panels = { config: 'config-page', hdmi: 'hdmi-page', overlay: 'overlay-page', 'wasm-store': 'wasm-store-page', 'sdr-ui': 'sdr-ui-page', 'sdr-info': 'sdr-info-page', 'display-injection': 'display-injection-page', console: 'console-page' };
  let current = null;

  function setupConfigSectionNav() {
    const list = document.getElementById('config-section-nav-list');
    const grid = document.querySelector('#config-page .config-grid');
    if (!list || !grid || list.dataset.ready === 'true') return;

    const sections = Array.from(grid.children).filter((wrapper) =>
      wrapper.matches('.config-card-wrapper') &&
      wrapper.querySelector(':scope > details.config-card > summary.card-header'),
    );
    for (const wrapper of sections) {
      const summary = wrapper.querySelector(':scope > details.config-card > summary.card-header');
      const title = summary.textContent.replace(/\s+/g, ' ').trim();
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'config-section-nav-item';
      button.dataset.label = title;
      button.setAttribute('aria-label', title);
      if (wrapper.dataset.advanced === 'true') button.dataset.advanced = 'true';
      button.innerHTML = '<span aria-hidden="true"></span><span class="sr-only"></span>';
      button.querySelector('.sr-only').textContent = title;
      button.addEventListener('click', () => {
        const details = wrapper.querySelector(':scope > details.config-card');
        if (!details) return;
        details.scrollIntoView({ behavior: 'smooth', block: 'start' });
        summary.focus({ preventScroll: true });
      });
      list.append(button);
    }
    list.dataset.ready = 'true';
  }

  const hdmiField = (id) => document.getElementById(id);
  const hdmiNumber = (id) => {
    const value = hdmiField(id)?.value ?? '';
    return value === '' ? 0 : Number(value);
  };
  function setHdmiStatus(message, error = false) {
    const status = document.getElementById('hdmi-status');
    if (!status) return;
    status.textContent = message;
    status.classList.toggle('is-error', error);
  }
  function setHdmiValues(resource) {
    const value = resource && resource.settings && typeof resource.settings === 'object'
      ? resource.settings
      : (resource || {});
    const set = (id, next) => {
      const element = hdmiField(id);
      if (element && next !== undefined && next !== null) element.value = String(next);
    };
    hdmiField('hdmi-enabled').checked = Boolean(value.enabled);
    set('hdmi-device', value.device ?? value.drm_device ?? '');
    set('hdmi-display', value.display ?? 'main');
    set('hdmi-rotation', value.rotation ?? 0);
    set('hdmi-scaling', value.scaling === false ? 'false' : 'true');
    hdmiField('hdmi-crop-enabled').checked = Boolean(value.crop_enabled);
    set('hdmi-crop-mode', value.crop_mode ?? '');
    set('hdmi-crop-x', value.crop_x ?? 0);
    set('hdmi-crop-y', value.crop_y ?? 0);
    set('hdmi-crop-w', value.crop_w ?? 0);
    set('hdmi-crop-h', value.crop_h ?? 0);
  }
  function getHdmiValues() {
    return {
      enabled: hdmiField('hdmi-enabled').checked,
      device: hdmiField('hdmi-device').value.trim(),
      display: hdmiField('hdmi-display').value.trim(),
      rotation: Number(hdmiField('hdmi-rotation').value),
      scaling: hdmiField('hdmi-scaling').value === 'true',
      crop_enabled: hdmiField('hdmi-crop-enabled').checked,
      crop_mode: hdmiField('hdmi-crop-mode').value,
      crop_x: hdmiNumber('hdmi-crop-x'),
      crop_y: hdmiNumber('hdmi-crop-y'),
      crop_w: hdmiNumber('hdmi-crop-w'),
      crop_h: hdmiNumber('hdmi-crop-h'),
    };
  }
  async function loadHdmi() {
    setHdmiStatus('Loading HDMI settings…');
    try {
      const response = await fetch('/hdmi', { headers: { Accept: 'application/json' } });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      setHdmiValues(await response.json());
      setHdmiStatus('Current HDMI settings loaded.');
    } catch (error) {
      setHdmiStatus(`Could not load HDMI settings: ${error.message}`, true);
    }
  }
  async function saveHdmi() {
    const save = document.getElementById('hdmi-save');
    if (save) save.disabled = true;
    setHdmiStatus('Saving HDMI settings…');
    try {
      const response = await fetch('/hdmi', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify(getHdmiValues()),
      });
      const text = await response.text();
      let result = {};
      try { result = text ? JSON.parse(text) : {}; } catch (_) {}
      if (!response.ok) {
        throw new Error(result.message || result.error || `HTTP ${response.status}`);
      }
      if (result.settings) setHdmiValues(result.settings);
      const notices = [];
      if (result.requires_reconnect !== false) notices.push('reconnect Android Auto');
      if (result.requires_restart) notices.push('restart the service if reconnect is not enough');
      setHdmiStatus(`HDMI settings saved; ${notices.join(' and ')}. No restart was performed.`);
    } catch (error) {
      setHdmiStatus(`Could not save HDMI settings: ${error.message}`, true);
    } finally {
      if (save) save.disabled = false;
    }
  }
  function setupHdmiPage() {
    const form = document.getElementById('hdmi-form');
    if (!form || form.dataset.ready === 'true') return;
    form.dataset.ready = 'true';
    document.getElementById('hdmi-refresh')?.addEventListener('click', loadHdmi);
    document.getElementById('hdmi-save')?.addEventListener('click', saveHdmi);
    form.addEventListener('submit', (event) => { event.preventDefault(); saveHdmi(); });
    loadHdmi();
  }

  function route() {
    const page = window.location.hash.replace(/^#\/?/, '').toLowerCase();
    return Object.prototype.hasOwnProperty.call(panels, page) ? page : 'config';
  }
  function show(page) {
    if (!Object.prototype.hasOwnProperty.call(panels, page)) page = 'config';
    if (current === page) return;
    for (const [id, elementId] of Object.entries(panels)) {
      document.getElementById(elementId).hidden = id !== page;
      const btn = document.querySelector(`.page-tab[data-page="${id}"]`);
      btn?.classList.toggle('is-active', id === page);
      btn?.setAttribute('aria-pressed', String(id === page));
    }
    document.getElementById('dashboard-section-label').textContent = names[page];
    // Saving a config should never be mistaken for saving the overlay or WASM state.
    for (const btn of document.querySelectorAll('[data-config-action]')) btn.hidden = page !== 'config';
    current = page;
    // Switching the main page starts at its heading, not the previous page scroll.
    window.scrollTo(0, 0);
    if (page === 'config') setupConfigSectionNav();
    if (page === 'hdmi') setupHdmiPage();
    document.dispatchEvent(new CustomEvent('dashboard-page', { detail: { page } }));
  }
  function setupConfigSectionNav() {
    const list = document.getElementById('config-section-nav-list');
    const select = document.getElementById('config-section-select');
    const grid = document.querySelector('#config-page .config-grid');
    if (!list || !grid || list.dataset.ready === 'true') return;
    const sections = Array.from(grid.children).filter((wrapper) =>
      wrapper.matches('.config-card-wrapper') &&
      wrapper.querySelector(':scope > details.config-card > summary.card-header'),
    );
    for (const wrapper of sections) {
      const summary = wrapper.querySelector(':scope > details.config-card > summary.card-header');
      const title = summary.textContent.replace(/\s+/g, ' ').trim();
      const jumpToSection = () => {
        const details = wrapper.querySelector(':scope > details.config-card');
        if (!details) return;
        details.scrollIntoView({ behavior: 'smooth', block: 'start' });
        summary.focus({ preventScroll: true });
      };
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'config-section-nav-item';
      button.dataset.label = title;
      button.setAttribute('aria-label', title);
      if (wrapper.dataset.advanced === 'true') button.dataset.advanced = 'true';
      button.innerHTML = '<span aria-hidden="true"></span><span class="sr-only"></span>';
      button.querySelector('.sr-only').textContent = title;
      button.addEventListener('click', jumpToSection);
      list.append(button);
      if (select) {
        const option = document.createElement('option');
        option.value = String(list.children.length - 1);
        option.textContent = title;
        if (wrapper.dataset.advanced === 'true') option.dataset.advanced = 'true';
        select.append(option);
      }
    }
    if (select) {
      select.addEventListener('change', () => {
        const button = list.children[Number(select.value)];
        if (button) button.click();
        select.value = '';
      });
    }
    list.dataset.ready = 'true';
  }
  document.addEventListener('DOMContentLoaded', () => {
    setupConfigSectionNav();
    for (const btn of document.querySelectorAll('.page-tab')) {
      btn.addEventListener('click', () => {
        const page = btn.dataset.page;
        if (route() === page) show(page);
        else window.location.hash = `/${page}`;
      });
    }
    window.addEventListener('hashchange', () => show(route()));
    show(route());
  });
})();
