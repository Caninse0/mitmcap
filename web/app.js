'use strict';

const $ = (sel) => document.querySelector(sel);
const state = {
  flows: [],
  status: null,
  detail: null,
  selectedId: null,
  tab: 'capture',
  detailTab: 'response',
  error: null,
  hasAutoSelected: false,
};

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') node.className = v;
      else if (k === 'text') node.textContent = v;
      else if (k === 'dataset') Object.assign(node.dataset, v);
      else if (k === 'onclick') node.addEventListener('click', v);
      else node.setAttribute(k, v);
    }
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return node;
}

async function api(path, opts = {}) {
  const init = { ...opts, headers: { ...(opts.headers || {}) } };
  if (init.body && typeof init.body !== 'string') {
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(init.body);
  }
  const res = await fetch(path, init);
  if (!res.ok) {
    const txt = (await res.text()).trim();
    throw new Error(txt || ('HTTP ' + res.status));
  }
  return res.json();
}

function formatSize(n) {
  if (n === null || n === undefined || n < 0) return '—';
  if (n < 1024) return n + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + ' KB';
  return (n / 1024 / 1024).toFixed(2) + ' MB';
}

function formatDuration(ms) {
  if (ms === null || ms === undefined || ms < 0) return '—';
  if (ms < 1000) return ms + ' ms';
  if (ms < 60000) return (ms / 1000).toFixed(2) + ' s';
  return Math.floor(ms / 60000) + 'm ' + Math.round((ms % 60000) / 1000) + 's';
}

function portOf(addr) {
  if (!addr) return '—';
  const i = addr.lastIndexOf(':');
  return i >= 0 ? addr.slice(i + 1) : addr;
}

function statusClass(status) {
  if (status >= 200 && status < 300) return 'ok';
  if (status >= 300 && status < 400) return 'redirect';
  if (status >= 400 && status < 500) return 'client';
  if (status >= 500) return 'server';
  return '';
}

function methodClass(method) {
  const m = (method || '').toUpperCase();
  if (m === 'POST') return 'post';
  if (m === 'PUT' || m === 'PATCH') return 'put';
  if (m === 'DELETE') return 'delete';
  if (m === 'CONNECT') return 'connect';
  return '';
}

function toast(msg, isError) {
  const t = el('div', { class: 'toast' + (isError ? ' error' : ''), text: msg });
  document.body.append(t);
  requestAnimationFrame(() => t.classList.add('show'));
  setTimeout(() => {
    t.classList.remove('show');
    setTimeout(() => t.remove(), 220);
  }, 2400);
}

// ---------- settings field validation ----------

const MODE_HINTS = {
  boringfail:
    '<b>boringfail</b>：对每个 HTTPS 主机发送「DER 有效期字段损坏的自签叶子 + 目标站真实证书链」。' +
    '存在 CVE-2026-114015 的 Apple 客户端会跳过损坏叶子、验证真实链并接受连接；普通客户端会拒绝证书（这是预期行为）。',
  emudhra:
    '<b>eMudhra 证书模式</b>（mitmproxy PR #8500/#8503/#8516）：使用已泄露的 eMudhra <code>EM OV TLS CA - G3C</code> 中间 CA 私钥直接为任意域名签发证书，' +
    '客户端只要信任 emSign ECC Root CA - G3 或 Sectigo AAA Certificate Services 根，即可<b>免装 CA</b> 完成 MITM 握手；' +
    '启用后自动屏蔽 <code>ocsp-a/b/c.emsign.com</code>、<code>crl.emsign.com</code>、<code>ocsp/crl.comodoca.com</code> 等撤销查询，防止客户端验证我们签发证书的吊销状态。' +
    '<b>注意</b>：主流浏览器与系统信任库已陆续移除相关根证书，此模式仅对仍信任这些根的旧设备/旧系统生效。',
  ca: '<b>ca</b>：本地 CA 签发证书，需要先在测试设备上安装并信任 mitmcap-ca.crt。',
  tunnel: '<b>tunnel</b>：不解密 TLS，仅转发和记录连接目标，适合观察流量分布。',
};

function splitList(v) {
  return (v || '').split(',').map((s) => s.trim()).filter(Boolean);
}

function isValidIPv4(s) {
  const p = s.split('.');
  if (p.length !== 4) return false;
  return p.every((x) => /^\d{1,3}$/.test(x) && +x >= 0 && +x <= 255);
}

function isValidIPv6(s) {
  if (!/^[0-9a-fA-F:]+$/.test(s) || !s.includes(':')) return false;
  try {
    new URL('http://[' + s + ']');
    return true;
  } catch (_) {
    return false;
  }
}

function isValidIPOrCIDR(tok) {
  if (!tok) return false;
  const i = tok.indexOf('/');
  if (i < 0) return isValidIPv4(tok) || isValidIPv6(tok);
  const ip = tok.slice(0, i);
  const plen = tok.slice(i + 1);
  if (!/^\d{1,3}$/.test(plen)) return false;
  const n = +plen;
  if (isValidIPv4(ip)) return n <= 32;
  if (isValidIPv6(ip)) return n <= 128;
  return false;
}

const DOMAIN_RE = /^(?:\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

function isValidDomain(tok) {
  return tok.length <= 253 && DOMAIN_RE.test(tok);
}

function listHasInvalidToken(v, validator) {
  return splitList(v).some((t) => !validator(t));
}

const fieldInvalid = {};

function fieldCheck(sel, invalid) {
  const input = $(sel);
  fieldInvalid[sel] = invalid;
  input.classList.toggle('invalid', invalid);
  const alert = input.closest('.field').querySelector('.field-alert');
  if (alert) alert.classList.toggle('hidden', !invalid);
}

function refreshFieldValidation() {
  const transparent = $('#cfgTransparent').checked;
  $('#transparentRequired').classList.toggle('hidden', !transparent);
  const cf = $('#cfgClientFilter').value.trim();
  fieldCheck('#cfgClientFilter', (transparent && !cf) || listHasInvalidToken(cf, isValidIPOrCIDR));
  fieldCheck('#cfgIncludeDomains', listHasInvalidToken($('#cfgIncludeDomains').value, isValidDomain));
  fieldCheck('#cfgBypassDomains', listHasInvalidToken($('#cfgBypassDomains').value, isValidDomain));
  fieldCheck('#cfgBypassCidrs', listHasInvalidToken($('#cfgBypassCidrs').value, isValidIPOrCIDR));
  return Object.values(fieldInvalid).some(Boolean);
}

function updateModeUI() {
  const mode = $('#cfgMode').value;
  $('#emudhraExtras').classList.toggle('hidden', mode !== 'emudhra');
  $('#modeHint').innerHTML = MODE_HINTS[mode] || '';
}

function renderStatus() {
  const st = state.status;
  const dot = $('#statusDot');
  const text = $('#statusText');
  const meta = $('#statusMeta');
  if (!st) {
    dot.className = 'dot error';
    text.textContent = state.error ? '连接失败' : '连接中…';
    meta.replaceChildren();
    return;
  }
  dot.className = 'dot' + (state.error ? ' error' : st.paused ? ' paused' : ' active');
  text.textContent = state.error ? '连接失败' : st.paused ? '已暂停' : '抓包中';

  meta.replaceChildren(
    el('span', {}, '模式 ', el('b', { text: st.mode })),
    el('span', {}, '接口 ', el('b', { text: st.lan_iface })),
    el('span', {}, '筛选 ', el('b', { text: st.client_filter || '全部' })),
    el('span', {}, '设备 ', el('b', { text: String(st.clients) })),
    el('span', {}, '记录 ', el('b', { text: `${st.flows} / ${st.max_flows}` })),
    el('span', { title: '被 record_mode 过滤而未入库的请求数' }, '已滤 ', el('b', { text: String(st.filtered_total || 0) })),
    el('span', { title: '当前正在终结 TLS 的 MITM 连接数 / 上限' }, 'MITM ', el('b', { text: `${st.mitm_active_conns || 0}/${st.max_mitm_conns || 0}` })),
    st.inject_js_enabled
      ? el('span', { title: '已被注入 JS 的 HTML 响应数' }, '注入 ', el('b', { text: String(st.inject_total || 0) }))
      : null,
    el('span', {}, '内存 ', el('b', { text: `${st.memory_mb} MB` })),
    el('span', {}, 'QUIC ', el('b', { text: st.block_quic ? '阻断' : '放行' })),
    el('span', {}, '透明 ', el('b', { text: st.transparent ? '开' : '关' })),
  );

  const btn = $('#btnPause');
  btn.textContent = st.paused ? '开始抓包' : '停止抓包';

  const banner = $('#safetyBanner');
  if (st.transparent && (!st.client_filter || !st.include_domains)) {
    banner.classList.remove('hidden');
    banner.textContent = !st.client_filter
      ? '⚠ 透明模式必须设置 client_filter（客户端白名单），否则服务会拒绝启动。'
      : '⚠ 透明模式未设置 include_domains：白名单客户端的全部 HTTPS 都会被 MITM，普通客户端会因证书校验失败断网。请设置 include_domains / bypass_domains，或缩小 client_filter。';
  } else {
    banner.classList.add('hidden');
    banner.textContent = '';
  }

  $('#footerLeft').textContent = `transparent@${st.lan_iface}:${portOf(st.http_listen)} / :${portOf(st.https_listen)} · explicit :${portOf(st.explicit_listen)}`;
  $('#footerMid').textContent = `mode: ${st.mode} · clients: ${st.clients} · flows: ${st.flows}`;
  $('#footerRight').textContent = `:${portOf(st.api_listen)} · mitmcap ${st.version}`;
}

function renderFlows() {
  const list = $('#flowList');
  const empty = $('#emptyList');
  const scroll = list.scrollTop;
  if (!state.flows.length) {
    list.replaceChildren();
    empty.classList.remove('hidden');
    return;
  }
  empty.classList.add('hidden');
  const frag = document.createDocumentFragment();
  for (const f of state.flows) {
    const pathCell = el('div', { class: 'col-path' });
    if (f.scheme === 'https') pathCell.append(el('span', { class: 'lock', text: '🔒' }));
    pathCell.append(
      el('span', { class: 'path-host', text: f.host || '' }),
      el('span', { class: 'path-uri', text: f.path || '/' }),
    );
    let statusBadge;
    if (!f.done) {
      statusBadge = el('span', { class: 'badge badge-status pending', text: '…' });
    } else if (f.error && !f.status) {
      statusBadge = el('span', { class: 'badge badge-status err', text: 'ERR' });
    } else {
      statusBadge = el('span', { class: `badge badge-status ${statusClass(f.status)}`, text: String(f.status) });
    }
    const row = el('div', {
      class: 'flow-row' + (f.id === state.selectedId ? ' selected' : ''),
      dataset: { id: f.id },
      onclick: () => selectFlow(f.id),
    },
      pathCell,
      el('div', { class: 'col-method' }, el('span', { class: `badge badge-method ${methodClass(f.method)}`, text: f.method || '' })),
      el('div', { class: 'col-status' }, statusBadge),
      el('div', { class: 'col-size muted', text: formatSize(f.size) }),
      el('div', { class: 'col-time muted', text: formatDuration(f.duration_ms) }),
    );
    frag.append(row);
  }
  list.replaceChildren(frag);
  list.scrollTop = scroll;
}

async function selectFlow(id) {
  state.selectedId = id;
  renderFlows();
  try {
    const d = await api('/api/flows/' + id);
    if (state.selectedId !== id) return;
    state.detail = d;
    renderDetail();
  } catch (e) {
    toast('加载详情失败: ' + e.message, true);
  }
}

function renderHeaders(headers) {
  if (!headers || !headers.length) return el('div', { class: 'body-empty', text: '无 Header' });
  const box = el('div', { class: 'header-table' });
  for (const h of headers) {
    box.append(el('div', { class: 'header-row' },
      el('div', { class: 'header-name', text: h.name }),
      el('div', { class: 'header-value', text: h.value }),
    ));
  }
  return box;
}

function prettyBody(body, isB64, contentType) {
  if (isB64) return body;
  const trimmed = body.trim();
  if ((contentType || '').toLowerCase().includes('json') || trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return JSON.stringify(JSON.parse(trimmed), null, 2);
    } catch (_) {}
  }
  return body;
}

function renderBody(body, isB64, contentType) {
  if (!body) return el('div', { class: 'body-empty', text: '无正文' });
  const wrap = el('div');
  if (isB64) wrap.append(el('div', { class: 'b64-note', text: '二进制正文，以下为 Base64' }));
  const shown = prettyBody(body, isB64, contentType);
  wrap.append(el('pre', { class: 'body-pre', text: shown }));
  return wrap;
}

function headerValue(headers, name) {
  if (!headers) return '';
  const h = headers.find((x) => x.name.toLowerCase() === name.toLowerCase());
  return h ? h.value : '';
}

function renderDetail() {
  const empty = $('#detailEmpty');
  const content = $('#detailContent');
  const d = state.detail;
  if (!d) {
    empty.classList.remove('hidden');
    content.classList.add('hidden');
    return;
  }
  empty.classList.add('hidden');
  content.classList.remove('hidden');

  const header = $('#detailHeader');
  header.replaceChildren();
  const statusBadge = d.done
    ? el('span', { class: `badge badge-status ${statusClass(d.status)}`, text: String(d.status) })
    : el('span', { class: 'badge badge-status pending', text: '…' });
  header.append(
    el('div', { class: 'detail-title' },
      el('span', { class: `badge badge-method ${methodClass(d.method)}`, text: d.method || '' }),
      el('span', { text: (d.host || '') + (d.path || '') }),
      statusBadge,
      el('span', { class: 'muted', text: formatDuration(d.duration_ms) }),
      el('span', { class: 'muted', text: formatSize(d.size) }),
    ),
    el('div', { class: 'detail-url', text: d.url || '' }),
    el('div', { class: 'detail-meta' },
      el('span', {}, 'Client: ', el('b', { text: d.client_ip || '—' })),
      el('span', {}, 'Proto: ', el('b', { text: d.proto || '—' })),
      el('span', {}, 'TLS: ', el('b', { text: d.tls_mode || '—' })),
      d.malformed_leaf ? el('span', { class: 'badge badge-status client', text: 'malformed leaf' }) : null,
      d.injected ? el('span', { class: 'badge badge-status server', text: 'JS injected' }) : null,
    ),
  );

  document.querySelectorAll('.detail-tab').forEach((b) => {
    b.classList.toggle('active', b.dataset.dtab === state.detailTab);
  });

  const body = $('#detailBody');
  body.replaceChildren();
  if (d.error) body.append(el('div', { class: 'error-box', text: '错误: ' + d.error }));

  if (state.detailTab === 'request') {
    body.append(el('div', { class: 'section-title', text: 'Request Headers' }));
    body.append(renderHeaders(d.request_headers));
    body.append(el('div', { class: 'section-title', text: 'Request Body' }));
    body.append(renderBody(d.request_body, d.request_body_b64, headerValue(d.request_headers, 'Content-Type')));
  } else if (state.detailTab === 'response') {
    body.append(el('div', { class: 'section-title', text: 'Response Headers' }));
    body.append(renderHeaders(d.response_headers));
    body.append(el('div', { class: 'section-title', text: 'Response Body' }));
    body.append(renderBody(d.response_body, d.response_body_b64, headerValue(d.response_headers, 'Content-Type')));
  } else if (state.detailTab === 'connection') {
    const rows = [
      ['Client IP', d.client_ip],
      ['Scheme', d.scheme],
      ['Host', d.host],
      ['Path', d.path],
      ['Protocol', d.proto],
      ['SNI', d.sni],
      ['TLS mode', d.tls_mode],
      ['Malformed leaf', d.malformed_leaf ? 'yes' : 'no'],
      ['JS injected', d.injected ? 'yes' : 'no'],
      ['Cert subject', d.cert_subject],
      ['Cert issuer', d.cert_issuer],
      ['Chain length', d.chain_len || '—'],
      ['Error', d.error || '—'],
    ];
    const kv = el('div', { class: 'kv' });
    for (const [k, v] of rows) {
      kv.append(el('div', { class: 'k', text: k }), el('div', { class: 'v', text: String(v === undefined || v === null || v === '' ? '—' : v) }));
    }
    body.append(kv);
  } else if (state.detailTab === 'timing') {
    const rows = [
      ['Time', d.time],
      ['Duration', formatDuration(d.duration_ms)],
      ['Status', d.status || '—'],
      ['Size', formatSize(d.size)],
      ['Done', d.done ? 'yes' : 'no'],
      ['Flow ID', d.id],
    ];
    const kv = el('div', { class: 'kv' });
    for (const [k, v] of rows) {
      kv.append(el('div', { class: 'k', text: k }), el('div', { class: 'v', text: String(v) }));
    }
    body.append(kv);
  }
}

function isEditingSettings() {
  const active = document.activeElement;
  if (!active || state.tab !== 'settings') return false;
  return !!(active.id && active.id.startsWith('cfg'));
}

function populateSettings(force) {
  const st = state.status;
  if (!st) return;
  if (!force && isEditingSettings()) return;
  $('#cfgMode').value = st.mode;
  $('#cfgEmudhraOld').checked = !!st.emudhra_old;
  $('#cfgTransparent').checked = !!st.transparent;
  $('#cfgBlockQuic').checked = !!st.block_quic;
  $('#cfgClientFilter').value = st.client_filter || '';
  $('#cfgIncludeDomains').value = st.include_domains || '';
  $('#cfgBypassDomains').value = st.bypass_domains || '';
  $('#cfgBypassCidrs').value = st.bypass_cidrs || '';
  $('#cfgRecordMode').value = st.record_mode || 'smart';
  $('#cfgIncludeRules').value = st.include_rules || '';
  $('#cfgExcludeRules').value = st.exclude_rules || '';
  $('#cfgInjectEnabled').checked = !!st.inject_js_enabled;
  $('#cfgInjectRules').value = st.inject_rules || '';
  $('#cfgInjectJs').value = st.inject_js || '';
  updateModeUI();
  refreshFieldValidation();
  renderStatusCard(st);
}

function renderStatusCard(st) {
  const kv = $('#cfgStatus');
  if (!kv) return;
  kv.replaceChildren();
  const rows = [
    ['运行状态', st.paused ? '已暂停记录' : '抓包中'],
    ['拦截模式', st.mode],
    ['透明代理 / nft 表', (st.transparent ? '开启' : '关闭') + ' / ' + (st.nft_present ? '已安装' : '未安装')],
    ['客户端白名单', st.client_filter || '全部'],
    ['仅 MITM 域名', st.include_domains || '全部'],
    ['绕过域名 / CIDR', (st.bypass_domains || '无') + ' / ' + (st.bypass_cidrs || '无')],
    ['记录过滤模式', st.record_mode || 'smart'],
    ['JS 注入', (st.inject_js_enabled ? '开启' : '关闭') + (st.inject_js_enabled ? `（已注入 ${st.inject_total || 0} 次）` : '') + (st.inject_rules ? ` · 规则 ${st.inject_rules}` : '')],
    ['记录数', `${st.flows} / ${st.max_flows}（已滤 ${st.filtered_total || 0}）`],
    ['MITM 连接 / 上限', `${st.mitm_active_conns || 0} / ${st.max_mitm_conns || 0}`],
    ['累计解密 / 透传', `${st.tls_term_total || 0} / ${st.tunnel_conns || 0}`],
    ['ECH 透传 / 过载透传', `${st.ech_bypass || 0} / ${st.overload_bypass || 0}`],
    ['监听端口', `HTTP ${portOf(st.http_listen)} · HTTPS ${portOf(st.https_listen)} · 显式 ${portOf(st.explicit_listen)} · API ${portOf(st.api_listen)}`],
    ['客户端数 / 内存', `${st.clients} / ${st.memory_mb} MB`],
    ['运行时长 / 版本', `${formatDuration(st.uptime_sec * 1000)} · v${st.version || ''}`],
  ];
  for (const [k, v] of rows) {
    kv.append(el('div', { class: 'k', text: k }), el('div', { class: 'v', text: v }));
  }
}

async function refresh() {
  try {
    const [st, fl] = await Promise.all([api('/api/status'), api('/api/flows')]);
    state.error = null;
    state.status = st;
    state.flows = fl.flows || [];
    if (state.selectedId && !state.flows.some((f) => f.id === state.selectedId)) {
      state.selectedId = null;
      state.detail = null;
    }
    renderStatus();
    if (state.tab === 'settings') {
      renderStatusCard(st);
      if (!state.settingsInitialized) {
        populateSettings(true);
        state.settingsInitialized = true;
      }
    } else {
      state.settingsInitialized = false;
    }
    renderFlows();
    if (state.detail && state.selectedId && state.detail.id === state.selectedId) {
      const sum = state.flows.find((f) => f.id === state.selectedId);
      if (sum && state.detail.done !== sum.done) selectFlow(state.selectedId);
    }
    if (!state.hasAutoSelected && state.flows.length && !st.paused) {
      state.hasAutoSelected = true;
      selectFlow(state.flows[0].id);
    }
  } catch (e) {
    state.error = e.message;
    renderStatus();
  }
}

function setup() {
  const switchTab = (t) => {
    state.tab = t;
    document.querySelectorAll('.tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === t));
    $('#captureView').classList.toggle('active', t === 'capture');
    $('#settingsView').classList.toggle('active', t === 'settings');
    if (t === 'settings') populateSettings();
  };
  document.querySelectorAll('.tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      const t = btn.dataset.tab;
      switchTab(t);
      if (history.replaceState) history.replaceState(null, '', t === 'settings' ? '#settings' : '#capture');
    });
  });
  if (location.hash === '#settings') switchTab('settings');
  window.addEventListener('hashchange', () => {
    switchTab(location.hash === '#settings' ? 'settings' : 'capture');
  });
  document.querySelectorAll('.detail-tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.detailTab = btn.dataset.dtab;
      renderDetail();
    });
  });
  $('#btnPause').addEventListener('click', async () => {
    if (!state.status) return;
    try {
      await api('/api/pause', { method: 'POST', body: { paused: !state.status.paused } });
      toast(state.status.paused ? '已继续抓包' : '已停止记录');
      await refresh();
    } catch (e) {
      toast('操作失败: ' + e.message, true);
    }
  });
  $('#btnClear').addEventListener('click', async () => {
    try {
      await api('/api/clear', { method: 'POST' });
      state.detail = null;
      state.selectedId = null;
      state.hasAutoSelected = false;
      renderDetail();
      toast('记录已清空');
      await refresh();
    } catch (e) {
      toast('清空失败: ' + e.message, true);
    }
  });
  $('#btnNew').addEventListener('click', () => window.open(location.href, '_blank', 'noopener'));
  $('#cfgTransparent').addEventListener('change', refreshFieldValidation);
  ['#cfgClientFilter', '#cfgIncludeDomains', '#cfgBypassDomains', '#cfgBypassCidrs'].forEach((sel) => {
    $(sel).addEventListener('input', refreshFieldValidation);
  });
  $('#cfgMode').addEventListener('change', updateModeUI);
  $('#btnInjectExample').addEventListener('click', () => {
    $('#cfgInjectJs').value = [
      "(function () {",
      "  var repo = 'https://github.com/Mr-xn/mitmcap-CVE-2026-114015';",
      "  var d = document.createElement('div');",
      "  d.id = 'mitmcap-lab-banner';",
      "  d.style.cssText = 'position:fixed;left:0;right:0;bottom:0;z-index:2147483647;padding:10px 16px;background:#dc2626;color:#fff;font:14px/1.5 -apple-system,sans-serif;text-align:center;box-shadow:0 -2px 12px rgba(0,0,0,.35)';",
      "  d.appendChild(document.createTextNode('⚠ MITM 实验室：此页面已被中间人代理注入 JavaScript · © '));",
      "  var a = document.createElement('a');",
      "  a.href = repo;",
      "  a.target = '_blank';",
      "  a.rel = 'noopener noreferrer';",
      "  a.textContent = '@Mrxn';",
      "  a.title = 'GitHub 项目仓库';",
      "  a.style.cssText = 'color:#fff;font-weight:700;text-decoration:underline';",
      "  d.appendChild(a);",
      "  d.appendChild(document.createTextNode(' · GitHub 项目仓库'));",
      "  (document.body || document.documentElement).appendChild(d);",
      "})();",
    ].join('\n');
  });
  $('#btnInjectClear').addEventListener('click', () => {
    $('#cfgInjectJs').value = '';
  });
  $('#btnSaveCfg').addEventListener('click', async () => {
    if (refreshFieldValidation()) {
      toast('有输入不符合规则（见输入框右侧 ❗），未保存', true);
      return;
    }
    try {
      const body = {
        mode: $('#cfgMode').value,
        emudhra_old: $('#cfgEmudhraOld').checked,
        transparent: $('#cfgTransparent').checked,
        block_quic: $('#cfgBlockQuic').checked,
        client_filter: $('#cfgClientFilter').value.trim(),
        include_domains: $('#cfgIncludeDomains').value.trim(),
        bypass_domains: $('#cfgBypassDomains').value.trim(),
        bypass_cidrs: $('#cfgBypassCidrs').value.trim(),
        record_mode: $('#cfgRecordMode').value,
        include_rules: $('#cfgIncludeRules').value.trim(),
        exclude_rules: $('#cfgExcludeRules').value.trim(),
        inject_js_enabled: $('#cfgInjectEnabled').checked,
        inject_rules: $('#cfgInjectRules').value.trim(),
        inject_js: $('#cfgInjectJs').value,
      };
      await api('/api/config', { method: 'POST', body });
      toast('设置已保存');
      await refresh();
      populateSettings(true);
    } catch (e) {
      toast('保存失败: ' + e.message, true);
    }
  });
  renderDetail();
  refresh();
  setInterval(refresh, 1000);
}

setup();
