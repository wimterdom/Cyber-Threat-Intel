{
const $ = (s, r = document) => r.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmtN = n => Number(n).toLocaleString('zh-TW');
const PAGE = 50;
const D = { meta: {}, cves: [], writeups: [], news: [], cti: [], actors: [] };
const S = { cPage: 1, nPage: 1, tPage: 1, gq: '' };
let WU = new Map(), CV = new Map();

/* ---------- theme ---------- */
const root = document.documentElement;
const mq = matchMedia('(prefers-color-scheme: dark)');
function isDark() { const t = root.dataset.theme; return t ? t === 'dark' : mq.matches; }
function syncTheme() { root.classList.toggle('dark', isDark()); $('#tlabel').textContent = isDark() ? '日間' : '夜間'; }
$('#theme').addEventListener('click', () => {
  const t = isDark() ? 'light' : 'dark';
  root.dataset.theme = t;
  try { localStorage.setItem('ci-theme', t); } catch (e) {}
  syncTheme(); if (curView === 'overview') drawTrend();
});
mq.addEventListener('change', syncTheme);
new MutationObserver(syncTheme).observe(root, { attributes: true, attributeFilter: ['data-theme'] });
syncTheme();

/* ---------- loading ---------- */
async function getJSON(name, onBytes) {
  const res = await fetch('data/' + name, { cache: 'no-cache' });
  if (!res.ok) throw new Error(name + ' ' + res.status);
  if (!res.body || !res.body.getReader) return res.json();
  const rd = res.body.getReader(); const parts = []; let n = 0;
  for (;;) { const { done, value } = await rd.read(); if (done) break; parts.push(value); n += value.length; onBytes(value.length); }
  const buf = new Uint8Array(n); let o = 0; for (const p of parts) { buf.set(p, o); o += p.length; }
  return JSON.parse(new TextDecoder().decode(buf));
}
async function load() {
  let got = 0; const est = 3.6e6;
  const tick = b => { got += b; $('#lbar').style.width = Math.min(98, got / est * 100) + '%'; $('#ltext').textContent = `正在載入情資資料… ${(got / 1048576).toFixed(1)} MB`; };
  const names = ['meta', 'cves', 'writeups', 'news', 'cti', 'actors'];
  const res = await Promise.allSettled(names.map(n => getJSON(n + '.json', tick)));
  res.forEach((r, i) => { if (r.status === 'fulfilled') D[names[i]] = r.value; else console.warn(r.reason); });
  if (!D.cves.length) { $('#ltext').textContent = '無法載入資料（data/*.json）。若在本機直接開啟檔案，請改用 HTTP 伺服器，例如 python -m http.server。'; return; }
  WU = new Map(); D.writeups.forEach(w => { WU.set(w.id, w); (w.cves || []).forEach(c => { if (!WU.has(c)) WU.set(c, w); }); });
  CV = new Map(D.cves.map(c => [c.id, c]));
  D.cves.forEach(c => { c._d = (c.kev && c.kev.added) || c.pub || ''; c._s = (c.cvss && c.cvss.score) || 0; c._t = (c.id + ' ' + (c.vendor || '') + ' ' + (c.product || '') + ' ' + (c.name || '') + ' ' + (c.cwe || []).join(' ') + ' ' + (c.kdesc || '')).toLowerCase(); });
  $('#loading').hidden = true;
  const u = D.meta.updated ? `最後更新：${D.meta.updated}（台北時間）` : '';
  $('#f-upd').textContent = u ? ' ' + u : ''; $('#ab-upd').textContent = u;
  initFilters(); route();
}

/* ---------- helpers ---------- */
const sevOf = c => (c.cvss && c.cvss.sev) ? c.cvss.sev.toUpperCase() : 'NA';
const sevTag = c => `<span class="sev ${esc(sevOf(c))}">${c.cvss ? esc(Number(c.cvss.score).toFixed(1)) : '—'}</span>`;
const cvName = c => c.name || (c.kdesc || c.desc || '').slice(0, 90);
const vp = c => [c.vendor, c.product].filter(Boolean).join(' ');
const href = id => '#cve-' + id;
const safeUrl = u => /^https?:\/\//i.test(u || '') ? u : '#';
const srcTag = x => x.authority === false ? '<span class="tag na">非權威來源</span>' : '<span class="tag au">權威來源</span>';
function pager(el, total, page, set) {
  const n = Math.ceil(total / PAGE); if (n <= 1) { el.innerHTML = ''; return; }
  const ps = new Set([1, n, page - 2, page - 1, page, page + 1, page + 2].filter(p => p >= 1 && p <= n));
  let h = `<button type="button" data-p="${page - 1}" ${page === 1 ? 'disabled' : ''} aria-label="上一頁">‹</button>`, last = 0;
  [...ps].sort((a, b) => a - b).forEach(p => { if (p - last > 1) h += '<button type="button" disabled>…</button>'; h += `<button type="button" data-p="${p}" class="${p === page ? 'on' : ''}">${p}</button>`; last = p; });
  h += `<button type="button" data-p="${page + 1}" ${page === n ? 'disabled' : ''} aria-label="下一頁">›</button>`;
  el.innerHTML = h;
  el.onclick = e => { const b = e.target.closest('button[data-p]'); if (b && !b.disabled) { set(+b.dataset.p); el.closest('.view').scrollIntoView(); } };
}
function hbars(el, rows) {
  const max = Math.max(1, ...rows.map(r => r[1]));
  el.innerHTML = rows.map(([k, v, h]) => `<div class="r"><span title="${esc(k)}">${h ? `<a href="${esc(h)}">${esc(k)}</a>` : esc(k)}</span><span class="t"><i style="width:${(v / max * 100).toFixed(1)}%"></i></span><span>${fmtN(v)}</span></div>`).join('');
}
const count = (arr, f) => { const m = new Map(); arr.forEach(x => [].concat(f(x)).forEach(k => k && m.set(k, (m.get(k) || 0) + 1))); return [...m].sort((a, b) => b[1] - a[1]); };

/* ---------- markdown ---------- */
function inline(s) {
  const codes = [];
  s = esc(s).replace(/`([^`]+)`/g, (_, c) => { codes.push(c); return `\u0000${codes.length - 1}\u0000`; });
  s = s.replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>')
       .replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g, (_, t, u) => `<a href="${u}" target="_blank" rel="noopener">${t}</a>`)
       .replace(/\b(CVE-\d{4}-\d{4,7})\b/g, (m) => CV.has(m) ? `<a href="${href(m)}">${m}</a>` : m);
  return s.replace(/\u0000(\d+)\u0000/g, (_, i) => `<code>${codes[i]}</code>`);
}
function md(src) {
  const L = String(src || '').replace(/\r/g, '').split('\n'); let h = '', i = 0, hid = 0; const toc = [];
  while (i < L.length) {
    let l = L[i];
    if (/^```/.test(l)) { const lang = l.slice(3).trim(); const b = []; i++; while (i < L.length && !/^```/.test(L[i])) b.push(L[i++]); i++;
      h += `<div class="cb">${lang ? `<span class="lang">${esc(lang)}</span>` : ''}<button class="cp" type="button">複製</button><pre><code>${esc(b.join('\n'))}</code></pre></div>`; continue; }
    const hm = l.match(/^(#{1,4})\s+(.*)$/);
    if (hm) { const lv = Math.min(4, Math.max(2, hm[1].length)); const id = 'sec-' + (++hid); if (lv === 2) toc.push([id, hm[2]]); h += `<h${lv} id="${id}">${inline(hm[2])}</h${lv}>`; i++; continue; }
    if (/^\|.*\|\s*$/.test(l) && /^\|[\s:|-]+\|\s*$/.test(L[i + 1] || '')) {
      const row = r => r.trim().replace(/^\||\|$/g, '').split('|').map(x => x.trim());
      const hd = row(l); i += 2; const rows = []; while (i < L.length && /^\|/.test(L[i])) rows.push(row(L[i++]));
      h += `<div class="tablewrap"><table${hd.length > 4 ? ' class="stack"' : ''}><thead><tr>${hd.map(x => `<th>${inline(x)}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(x => `<td>${inline(x)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`; continue; }
    if (/^\s*([-*]|\d+\.)\s+/.test(l)) { const ol = /^\s*\d+\./.test(l); const it = [];
      while (i < L.length && /^\s*([-*]|\d+\.)\s+/.test(L[i])) { let t = L[i++].replace(/^\s*([-*]|\d+\.)\s+/, ''); while (i < L.length && /^\s{2,}\S/.test(L[i]) && !/^\s*([-*]|\d+\.)\s+/.test(L[i])) t += ' ' + L[i++].trim(); it.push(t); }
      h += `<${ol ? 'ol' : 'ul'}>${it.map(t => `<li>${inline(t)}</li>`).join('')}</${ol ? 'ol' : 'ul'}>`; continue; }
    if (/^>\s?/.test(l)) { const b = []; while (i < L.length && /^>\s?/.test(L[i])) b.push(L[i++].replace(/^>\s?/, '')); h += `<blockquote>${inline(b.join(' '))}</blockquote>`; continue; }
    if (!l.trim()) { i++; continue; }
    const p = []; while (i < L.length && L[i].trim() && !/^(```|#{1,4}\s|\||\s*([-*]|\d+\.)\s|>)/.test(L[i])) p.push(L[i++]);
    if (!p.length) p.push(L[i++]);
    h += `<p>${inline(p.join(' '))}</p>`;
  }
  return { html: h, toc };
}
document.addEventListener('click', e => {
  const b = e.target.closest('.cp'); if (!b) return;
  const t = b.parentElement.querySelector('code').textContent;
  navigator.clipboard?.writeText(t).then(() => { b.textContent = '已複製'; setTimeout(() => b.textContent = '複製', 1500); }, () => { b.textContent = '無法複製'; });
});

/* ---------- views ---------- */
let curView = '';
const VIEWS = ['overview', 'cves', 'writeups', 'news', 'cti', 'actors', 'about'];
function show(v) {
  document.querySelectorAll('.view').forEach(s => s.hidden = s.id !== 'v-' + v);
  document.querySelectorAll('#tabs a').forEach(a => a.classList.toggle('on', a.dataset.v === v || (v === 'detail' && a.dataset.v === (S.from || ''))));
  curView = v;
}
function route() {
  if (!D.cves.length) return;
  const h = decodeURIComponent(location.hash.slice(1)) || 'overview';
  closeModal();
  if (h.startsWith('cve-')) { S.from = WU.has(h.slice(4)) && S.from === 'writeups' ? 'writeups' : 'cves'; show('detail'); renderDetail(h.slice(4)); window.scrollTo(0, 0); return; }
  if (h === 'search') { S.from = ''; show('detail'); renderSearch(); window.scrollTo(0, 0); return; }
  const v = VIEWS.includes(h) ? h : 'overview';
  S.from = v; show(v); window.scrollTo(0, 0);
  ({ overview: renderOverview, cves: renderCves, writeups: renderWriteups, news: renderNews, cti: renderCti, actors: renderActors, about: renderAbout })[v]();
}
addEventListener('hashchange', route);

/* overview */
function drawTrend() {
  const svg = $('#trend'); if (!svg || svg.closest('[hidden]')) return;
  const W = svg.clientWidth || 600, H = svg.clientHeight || 300, pl = 34, pb = 26, pt = 10;
  const m = new Map(), r = new Map();
  D.cves.forEach(c => { if (!c.kev) return; const k = c.kev.added.slice(0, 7); m.set(k, (m.get(k) || 0) + 1); if (c.kev.ransom) r.set(k, (r.get(k) || 0) + 1); });
  const keys = [...m.keys()].sort(); if (!keys.length) return;
  const months = []; let [y, mo] = keys[0].split('-').map(Number); const [ey, em] = keys[keys.length - 1].split('-').map(Number);
  while (y < ey || (y === ey && mo <= em)) { months.push(`${y}-${String(mo).padStart(2, '0')}`); if (++mo > 12) { mo = 1; y++; } }
  const cap = Math.max(...months.map(k => m.get(k) || 0));
  const top = Math.min(cap, 120); const sy = v => pt + (H - pt - pb) * (1 - Math.min(v, top) / top);
  const bw = (W - pl) / months.length;
  let g = '';
  [0, Math.round(top / 2), top].forEach(v => { g += `<line class="gl" x1="${pl}" x2="${W}" y1="${sy(v)}" y2="${sy(v)}"/><text class="ax" x="${pl - 6}" y="${sy(v) + 4}" text-anchor="end">${v}</text>`; });
  months.forEach((k, i) => {
    const v = m.get(k) || 0, rv = r.get(k) || 0, x = pl + i * bw + bw * .12, w = Math.max(1, bw * .76);
    g += `<rect class="b" x="${x}" y="${sy(v)}" width="${w}" height="${H - pb - sy(v)}"><title>${k}：${v} 個漏洞（勒索軟體利用 ${rv}）${v > top ? '，柱狀已截斷' : ''}</title></rect>`;
    if (rv) g += `<rect class="b r" x="${x}" y="${sy(rv)}" width="${w}" height="${H - pb - sy(rv)}"><title>${k}：勒索軟體利用 ${rv}</title></rect>`;
    if (k.endsWith('-01') || (i === 0 && +k.slice(5) < 10)) g += `<text class="ax" x="${pl + i * bw}" y="${H - 8}">${k.slice(0, 4)}</text>`;
  });
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`); svg.innerHTML = g;
}
const ro = new ResizeObserver(() => drawTrend()); ro.observe($('#trend'));
function renderOverview() {
  const kev = D.cves.filter(c => c.kev);
  const now = new Date(), yr = now.getFullYear(), md_ = `${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}`;
  const thisY = kev.filter(c => c.kev.added.startsWith(yr)).length;
  const lastY = kev.filter(c => c.kev.added.startsWith(yr - 1) && c.kev.added.slice(5) <= md_).length;
  const diff = lastY ? Math.round((thisY - lastY) / lastY * 100) : 0;
  $('#h-title').textContent = `${yr} 年至今已有 ${fmtN(thisY)} 個漏洞遭實際利用`;
  $('#h-sub').textContent = lastY ? `比 ${yr - 1} 年同期（${fmtN(lastY)} 個）${diff >= 0 ? '增加' : '減少'} ${Math.abs(diff)}%。紅色為 CISA 確認曾被勒索軟體利用的漏洞。` : '紅色為 CISA 確認曾被勒索軟體利用的漏洞。';
  const crit = D.cves.filter(c => sevOf(c) === 'CRITICAL').length, ran = kev.filter(c => c.kev.ransom).length;
  $('#kpis').innerHTML = [[fmtN(kev.length), '已遭利用漏洞（KEV）', 1], [fmtN(crit), 'Critical 等級漏洞'], [fmtN(ran), '曾被勒索軟體利用'], [fmtN(D.writeups.length), '研究員技術報告']]
    .map(([b, s, hot]) => `<div class="kpi${hot ? ' hot' : ''}"><b>${b}</b><span>${s}</span></div>`).join('');
  drawTrend();
  $('#o-kev').innerHTML = kev.slice(0, 7).map(c => `<li><a href="${href(c.id)}">${esc(c.id)} · ${esc(vp(c))}</a><small>${esc(c.kev.added)} · ${esc(cvName(c))}</small></li>`).join('');
  $('#o-news').innerHTML = D.news.slice(0, 7).map(n => `<li><a href="${esc(safeUrl(n.url))}" target="_blank" rel="noopener">${esc(n.title)}</a><small>${esc(n.date)} · ${esc(n.source)}${n.authority === false ? '（非權威來源）' : ''}</small></li>`).join('');
  $('#o-cti').innerHTML = D.cti.slice(0, 6).map(n => `<li><a href="${esc(safeUrl(n.url))}" target="_blank" rel="noopener">${esc(n.title)}</a><small>${esc(n.date)} · ${esc(n.source)}</small></li>`).join('');
  hbars($('#o-vendors'), count(kev, c => c.vendor).slice(0, 10));
  hbars($('#o-cwe'), count(D.cves, c => (c.cwe || []).slice(0, 1)).slice(0, 10).map(([k, v]) => [`${k} ${(kb(k) || {}).n || ''}`, v]));
  $('#o-writeups').innerHTML = [...D.writeups].sort((a, b) => String(b.date).localeCompare(String(a.date))).slice(0, 6).map(wcard).join('');
}

/* cves */
function initFilters() {
  const ys = [...new Set(D.cves.map(c => c._d.slice(0, 4)).filter(Boolean))].sort().reverse();
  $('#c-year').innerHTML += ys.map(y => `<option>${esc(y)}</option>`).join('');
  const ny = [...new Set(D.news.map(n => (n.date || '').slice(0, 4)).filter(Boolean))].sort().reverse();
  $('#n-year').innerHTML += ny.map(y => `<option>${esc(y)}</option>`).join('');
  const ty = [...new Set(D.cti.map(n => (n.date || '').slice(0, 4)).filter(Boolean))].sort().reverse();
  $('#t-year').innerHTML += ty.map(y => `<option>${esc(y)}</option>`).join('');
  $('#t-src').innerHTML += count(D.cti, n => n.source).map(([s]) => `<option>${esc(s)}</option>`).join('');
  $('#w-tag').innerHTML += count(D.writeups, w => w.tags || []).map(([s]) => `<option>${esc(s)}</option>`).join('');
  const bind = (ids, fn, pageKey) => ids.forEach(id => $(id).addEventListener('input', () => { if (pageKey) S[pageKey] = 1; fn(); }));
  bind(['#c-q', '#c-sev', '#c-year', '#c-src', '#c-sort'], renderCves, 'cPage');
  bind(['#n-q', '#n-region', '#n-auth', '#n-year'], renderNews, 'nPage');
  bind(['#t-q', '#t-src', '#t-year'], renderCti, 'tPage');
  bind(['#w-q', '#w-tag'], renderWriteups);
  bind(['#a-q'], renderActors);
  try { const f = JSON.parse(sessionStorage.getItem('ci-cf') || '{}'); for (const k in f) if ($(k)) $(k).value = f[k]; } catch (e) {}
}
function renderCves() {
  const q = $('#c-q').value.trim().toLowerCase(), sev = $('#c-sev').value, yr = $('#c-year').value, src = $('#c-src').value, so = $('#c-sort').value;
  try { sessionStorage.setItem('ci-cf', JSON.stringify({ '#c-sev': sev, '#c-year': yr, '#c-src': src, '#c-sort': so })); } catch (e) {}
  const terms = q.split(/\s+/).filter(Boolean);
  let a = D.cves.filter(c => (!sev || sevOf(c) === sev) && (!yr || c._d.startsWith(yr)) &&
    (!src || (src === 'kev' && c.kev) || (src === 'ransom' && c.kev && c.kev.ransom) || (src === 'wu' && WU.has(c.id)) || (src === 'nvd' && c.src === 'NVD')) &&
    terms.every(t => c._t.includes(t)));
  if (so === 'score') a.sort((x, y) => y._s - x._s || y._d.localeCompare(x._d));
  else if (so === 'id') a.sort((x, y) => { const [, ay, an] = x.id.split('-'), [, by, bn] = y.id.split('-'); return by - ay || bn - an; });
  else a.sort((x, y) => y._d.localeCompare(x._d));
  $('#c-count').textContent = `符合 ${fmtN(a.length)} 筆，共 ${fmtN(D.cves.length)} 筆`;
  const p = Math.min(S.cPage, Math.max(1, Math.ceil(a.length / PAGE)));
  const rows = a.slice((p - 1) * PAGE, p * PAGE);
  $('#c-table tbody').innerHTML = rows.length ? rows.map(c => `<tr data-id="${esc(c.id)}"><td class="cid"><a href="${href(c.id)}">${esc(c.id)}</a></td><td>${esc(vp(c)) || '—'}</td><td>${esc(cvName(c))} ${c.kev ? '<span class="tag kev">KEV</span>' : ''}${c.kev && c.kev.ransom ? ' <span class="tag kev">勒索</span>' : ''}${WU.has(c.id) ? ' <span class="tag au">研究報告</span>' : ''}</td><td>${sevTag(c)}</td><td>${esc(c._d)}</td></tr>`).join('') : '<tr><td colspan="5" class="empty">沒有符合條件的漏洞。</td></tr>';
  pager($('#c-pager'), a.length, p, n => { S.cPage = n; renderCves(); });
}
$('#c-table').addEventListener('click', e => { const tr = e.target.closest('tr[data-id]'); if (tr && !e.target.closest('a')) location.hash = 'cve-' + tr.dataset.id; });

/* writeups */
function wcard(w) {
  const c = CV.get(w.id) || {};
  return `<a class="card" href="${href(w.id)}"><span class="id">${esc(w.id)}${c.cvss ? ' · CVSS ' + esc(c.cvss.score) : ''}</span><h3>${esc(w.title || w.id)}</h3><p>${esc(vp(c))}${w.date ? ' · ' + esc(w.date) : ''}</p><div class="tags">${w.ai ? '<span class="tag ai">AI 輔助</span>' : ''}${(w.tags || []).slice(0, 4).map(t => `<span class="tag">${esc(t)}</span>`).join('')}</div></a>`;
}
function renderWriteups() {
  const q = $('#w-q').value.trim().toLowerCase(), t = $('#w-tag').value;
  const a = D.writeups.filter(w => (!t || (w.tags || []).includes(t)) && (!q || (w.id + ' ' + w.title + ' ' + (w.tags || []).join(' ') + ' ' + w.body).toLowerCase().includes(q)))
    .sort((x, y) => String(y.date).localeCompare(String(x.date)));
  $('#w-list').innerHTML = a.length ? a.map(wcard).join('') : '<p class="empty">沒有符合的報告。</p>';
}

/* news / cti */
function feedItem(n, cti) {
  return `<li><time>${esc(n.date)}</time><div><h3><a href="${esc(safeUrl(n.url))}" target="_blank" rel="noopener">${esc(n.title)}</a></h3>${n.summary ? `<p>${esc(n.summary)}</p>` : ''}<div class="tags"><span class="tag">${esc(n.source)}</span>${srcTag(n)}${n.region ? `<span class="tag">${esc(n.region)}</span>` : ''}${n.type ? `<span class="tag">${esc(n.type)}</span>` : ''}${(n.tags || []).slice(0, 3).map(t => `<span class="tag">${esc(t)}</span>`).join('')}${(n.actors || []).map(t => `<span class="tag">${esc(t)}</span>`).join('')}</div>${(n.cves || []).length ? `<div class="cvel">${n.cves.map(c => CV.has(c) ? `<a href="${href(c)}">${esc(c)}</a>` : `<span>${esc(c)}</span>`).join(' ')}</div>` : ''}</div></li>`;
}
function textOf(n) { return (n.title + ' ' + (n.summary || '') + ' ' + n.source + ' ' + (n.tags || []).join(' ') + ' ' + (n.actors || []).join(' ') + ' ' + (n.cves || []).join(' ')).toLowerCase(); }
function renderNews() {
  const q = $('#n-q').value.trim().toLowerCase(), rg = $('#n-region').value, au = $('#n-auth').value, yr = $('#n-year').value;
  const a = D.news.filter(n => (!rg || n.region === rg) && (!au || String(n.authority === false ? 0 : 1) === au) && (!yr || (n.date || '').startsWith(yr)) && (!q || textOf(n).includes(q)));
  $('#n-count').textContent = `符合 ${fmtN(a.length)} 則，共 ${fmtN(D.news.length)} 則`;
  const p = Math.min(S.nPage, Math.max(1, Math.ceil(a.length / PAGE)));
  $('#n-list').innerHTML = a.slice((p - 1) * PAGE, p * PAGE).map(n => feedItem(n)).join('') || '<li class="empty">沒有符合的新聞。</li>';
  pager($('#n-pager'), a.length, p, n => { S.nPage = n; renderNews(); });
}
function renderCti() {
  const q = $('#t-q').value.trim().toLowerCase(), sr = $('#t-src').value, yr = $('#t-year').value;
  const a = D.cti.filter(n => (!sr || n.source === sr) && (!yr || (n.date || '').startsWith(yr)) && (!q || textOf(n).includes(q)));
  $('#t-count').textContent = `符合 ${fmtN(a.length)} 份，共 ${fmtN(D.cti.length)} 份`;
  const p = Math.min(S.tPage, Math.max(1, Math.ceil(a.length / PAGE)));
  $('#t-list').innerHTML = a.slice((p - 1) * PAGE, p * PAGE).map(n => feedItem(n, 1)).join('') || '<li class="empty">沒有符合的報告。</li>';
  pager($('#t-pager'), a.length, p, n => { S.tPage = n; renderCti(); });
}

/* actors */
function renderActors() {
  const q = $('#a-q').value.trim().toLowerCase();
  const a = D.actors.slice().sort((p, r) => r.techniques.length - p.techniques.length).filter(x => !q || (x.id + ' ' + x.name + ' ' + x.aliases.join(' ') + ' ' + x.desc + ' ' + x.software.join(' ') + ' ' + x.techniques.map(t => t.id).join(' ')).toLowerCase().includes(q));
  $('#a-list').innerHTML = a.map(x => `<button type="button" class="actor" data-id="${esc(x.id)}"><span class="id">${esc(x.id)} · ${x.techniques.length} 項技術</span><b>${esc(x.name)}</b><small>${esc(x.aliases.slice(0, 6).join('、') || x.desc.slice(0, 80))}</small></button>`).join('') || '<p class="empty">沒有符合的組織。</p>';
}
$('#a-list').addEventListener('click', e => { const b = e.target.closest('.actor'); if (b) openActor(b.dataset.id); });
const TAC = { 'reconnaissance': '偵察', 'resource-development': '資源開發', 'initial-access': '初始存取', 'execution': '執行', 'persistence': '持續性', 'privilege-escalation': '權限提升', 'defense-evasion': '防禦規避', 'credential-access': '憑證存取', 'discovery': '探索', 'lateral-movement': '橫向移動', 'collection': '收集', 'command-and-control': '命令與控制', 'exfiltration': '資料外洩', 'impact': '衝擊' };
function openActor(id) {
  const x = D.actors.find(a => a.id === id); if (!x) return;
  const by = new Map(); x.techniques.forEach(t => (t.tactics.length ? t.tactics : ['other']).forEach(k => { if (!by.has(k)) by.set(k, []); by.get(k).push(t); }));
  const order = Object.keys(TAC).filter(k => by.has(k));
  const rel = D.cti.filter(n => (n.actors || []).some(a => a.toLowerCase() === x.name.toLowerCase() || x.aliases.some(al => al.toLowerCase() === a.toLowerCase())) || [x.name, ...x.aliases].some(al => al.length > 4 && (n.title + ' ' + (n.summary || '')).includes(al)));
  $('#mbody').innerHTML = `<p class="dhead-id" style="font-family:var(--f-mono);color:var(--acc);margin:0">${esc(x.id)}</p><h2 id="m-title" style="font-size:30px;margin-top:4px">${esc(x.name)}</h2>
    ${x.aliases.length ? `<p class="muted">別名：${esc(x.aliases.join('、'))}</p>` : ''}
    <p>${esc(x.desc)}</p>
    <p class="muted" style="font-size:14px">ATT&amp;CK 建立 ${esc(x.created)} · 更新 ${esc(x.modified)} · <a href="${esc(safeUrl(x.url))}" target="_blank" rel="noopener">MITRE ATT&amp;CK 頁面</a></p>
    ${rel.length ? `<h3>相關 CTI 報告</h3><ul>${rel.slice(0, 8).map(n => `<li><a href="${esc(safeUrl(n.url))}" target="_blank" rel="noopener">${esc(n.title)}</a> <span class="muted">${esc(n.date)}</span></li>`).join('')}</ul>` : ''}
    ${x.software.length ? `<h3>使用的惡意程式與工具（${x.software.length}）</h3><div class="tags">${x.software.map(s => `<span class="tag">${esc(s)}</span>`).join('')}</div>` : ''}
    <h3 style="margin-top:20px">ATT&amp;CK 技術（${x.techniques.length}）</h3>
    ${order.map(k => `<h4 style="margin:12px 0 4px">${esc(TAC[k])}</h4><div class="tech">${by.get(k).map(t => `<span><code>${esc(t.id)}</code> ${esc(t.name)}</span>`).join('')}</div>`).join('')}`;
  $('#modal').hidden = false; $('#mclose').focus();
}
function closeModal() { $('#modal').hidden = true; }
$('#mclose').addEventListener('click', closeModal);
$('#modal').addEventListener('click', e => { if (e.target.id === 'modal') closeModal(); });
addEventListener('keydown', e => { if (e.key === 'Escape') closeModal(); });

/* about */
function renderAbout() {
  const f = D.meta.feeds || [];
  $('#ab-feeds tbody').innerHTML = f.length ? f.map(x => `<tr><td>${esc(x.feed)}</td><td>${x.ok ? '✓ 正常' : `<span style="color:var(--crit)">✕ 失敗</span><br><small class="muted">${esc(x.error || '')}</small>`}</td><td>${x.ok ? esc(x.new ?? '') : ''}</td></tr>`).join('') : '<tr><td colspan="3" class="muted">尚未執行每日抓取；首次部署後於 GitHub Actions 手動執行一次即可。</td></tr>';
}

/* detail */
function kb(id) { let e = window.CWE_KB && CWE_KB[id]; let g = 0; while (e && e.ref && g++ < 3) e = CWE_KB[e.ref]; return e; }
function autoAnalysis(c) {
  const cw = (c.cwe || []).map(id => [id, kb(id)]).filter(x => x[1]);
  const prim = cw[0];
  const desc = c.kdesc || c.desc || '';
  let s = `## 概要\n\n${desc}\n\n`;
  if (c.desc && c.kdesc && c.desc !== c.kdesc) s += `> CVE.org 官方描述：${c.desc}\n\n`;
  if (!prim) {
    s += `## 分析\n\n此漏洞的弱點類型${(c.cwe || []).length ? `（${c.cwe.join('、')}）` : ''}尚未收錄於自動分析知識庫。請參考官方描述與下方參考連結。${c.kev ? '\n\n此漏洞已列入 CISA KEV，代表已有實際攻擊利用，應優先修補。' : ''}\n`;
    return s;
  }
  const [cid, k] = prim;
  s += `## 攻擊手法\n\n**弱點類型：${cid} ${k.n}**　ATT&CK：${k.t.map(t => '`' + t + '`').join('、')}\n\n${k.a}\n\n`;
  if (c.kev) s += `CISA 已確認此漏洞遭實際利用（${c.kev.added} 列入 KEV）${c.kev.ransom ? '，且曾被勒索軟體攻擊活動使用' : ''}。\n\n`;
  if (c.cvss && c.cvss.vec) s += `CVSS 向量 \`${c.cvss.vec}\`：${vecText(c.cvss.vec)}\n\n`;
  s += `## 漏洞原理\n\n${k.p}\n\n`;
  if (cw.length > 1) s += `同時對應：${cw.slice(1).map(([i, x]) => `${i} ${x.n}`).join('、')}。\n\n`;
  s += `## 利用方式\n\n${k.e.split('\n').map(x => x.trim()).join('\n')}\n\n`;
  s += `## 程式碼分析（同類型漏洞示意）\n\n以下為 ${k.n} 的典型有漏洞寫法與修正方式，用於理解根因，並非此產品的實際原始碼。\n\n\`\`\`\n${k.v}\n\`\`\`\n\n`;
  s += `## 偵測與緩解\n\n- 依原廠公告升級至修補版本${c.kev && c.kev.due ? `（CISA 要求聯邦機關於 ${c.kev.due} 前完成）` : ''}。\n- ${k.d}\n`;
  return s;
}
function vecText(v) {
  const m = Object.fromEntries(v.split('/').map(x => x.split(':')));
  const av = { N: '可從網路遠端攻擊', A: '需在相鄰網路', L: '需本機存取', P: '需實體接觸' }[m.AV] || '';
  const pr = { N: '不需任何權限', L: '需低權限帳號', H: '需高權限帳號' }[m.PR] || '';
  const ui = { N: '不需使用者互動', R: '需使用者互動', P: '需使用者被動互動', A: '需使用者主動互動' }[m.UI] || '';
  return [av, pr, ui].filter(Boolean).join('、') + '。';
}
function renderDetail(id) {
  const c = CV.get(id), w = WU.get(id), el = $('#detail');
  if (!c && !w) { el.innerHTML = `<p class="crumb"><a href="#cves">← 漏洞資料庫</a></p><h1>${esc(id)}</h1><p>資料庫中沒有此 CVE。<a href="https://nvd.nist.gov/vuln/detail/${esc(id)}" target="_blank" rel="noopener">到 NVD 查詢</a></p>`; return; }
  const x = c || { id, cwe: [], refs: [] };
  const body = w ? w.body : autoAnalysis(x);
  const { html, toc } = md(body);
  const rel = [...D.news, ...D.cti].filter(n => (n.cves || []).includes(id) || (w && (w.cves || []).some(cc => (n.cves || []).includes(cc))));
  const refs = [...new Set([...(x.notes || []), ...(x.refs || []), 'https://nvd.nist.gov/vuln/detail/' + id, 'https://www.cve.org/CVERecord?id=' + id])].filter(u => /^https?:/.test(u));
  const relCves = w ? (w.cves || []).filter(cc => cc !== id) : [];
  el.innerHTML = `<p class="crumb"><a href="#${S.from === 'writeups' ? 'writeups' : 'cves'}">← ${S.from === 'writeups' ? '技術分析報告' : '漏洞資料庫'}</a></p>
  <div class="dhead"><div><span class="cid">${esc(id)}</span><h1>${esc(w ? w.title : cvName(x))}</h1>
    <div class="tags">${x.kev ? '<span class="tag kev">CISA KEV 已遭利用</span>' : ''}${x.kev && x.kev.ransom ? '<span class="tag kev">勒索軟體已利用</span>' : ''}${w ? (w.ai ? '<span class="tag ai">AI 輔助撰寫・未經人工審閱</span>' : '<span class="tag au">研究員技術分析</span>') : '<span class="tag">依 CWE 自動分析</span>'}${(w && w.tags || []).map(t => `<span class="tag">${esc(t)}</span>`).join('')}</div></div>
    <div class="score ${esc(sevOf(x))}"><b>${x.cvss ? esc(Number(x.cvss.score).toFixed(1)) : '—'}</b><small>CVSS ${esc(x.cvss ? x.cvss.ver : '')} · ${esc(x.cvss ? x.cvss.sev : '未評分')}</small></div></div>
  <dl class="facts">
    <div><dt>廠商／產品</dt><dd>${esc(vp(x)) || '—'}</dd></div>
    <div><dt>弱點類型</dt><dd>${(x.cwe || []).map(k => esc(k + ' ' + ((kb(k) || {}).n || ''))).join('<br>') || '—'}</dd></div>
    <div><dt>CVE 發布</dt><dd>${esc(x.pub || '—')}</dd></div>
    <div><dt>列入 KEV</dt><dd>${x.kev ? esc(x.kev.added) + (x.kev.due ? `<br><small class="muted">修補期限 ${esc(x.kev.due)}</small>` : '') : '未列入'}</dd></div>
    ${x.ssvc && Object.keys(x.ssvc).length ? `<div><dt>CISA SSVC</dt><dd>${Object.entries(x.ssvc).map(([k, v]) => esc(k + '：' + v)).join('<br>')}</dd></div>` : ''}
  </dl>
  <div class="dgrid"><article class="prose">
    ${w ? (w.ai ? `<p class="note warn">本報告由 AI 依官方資料輔助撰寫（${esc(w.author || '')}），尚未經人工審閱，請以原廠公告為準。</p>` : '') : `<p class="note">此漏洞尚無研究員專屬報告。以下依 CWE 弱點類型知識庫與官方資料自動整理，程式碼為同類型漏洞的示意。</p>`}
    ${html}
  </article>
  <aside class="side">
    ${toc.length ? `<nav class="toc" aria-label="章節">${toc.map(([i, t]) => `<a href="#${i}" data-jump="${i}">${esc(t)}</a>`).join('')}</nav>` : ''}
    ${relCves.length ? `<h3>相關 CVE</h3><ul>${relCves.map(cc => `<li>${CV.has(cc) ? `<a href="${href(cc)}">${esc(cc)}</a>` : esc(cc)}</li>`).join('')}</ul>` : ''}
    ${rel.length ? `<h3>相關新聞與報告</h3><ul>${rel.slice(0, 10).map(n => `<li><a href="${esc(safeUrl(n.url))}" target="_blank" rel="noopener">${esc(n.title)}</a> <small class="muted">${esc(n.source)}</small></li>`).join('')}</ul>` : ''}
    <h3>參考資料</h3><ul>${refs.slice(0, 14).map(u => `<li><a href="${esc(u)}" target="_blank" rel="noopener">${esc(u.replace(/^https?:\/\//, '').slice(0, 70))}</a></li>`).join('')}</ul>
  </aside></div>`;
  el.querySelectorAll('[data-jump]').forEach(a => a.addEventListener('click', e => { e.preventDefault(); document.getElementById(a.dataset.jump)?.scrollIntoView({ behavior: 'smooth' }); }));
}

/* global search */
$('#gform').addEventListener('submit', e => {
  e.preventDefault(); const q = $('#q').value.trim(); if (!q) return;
  const m = q.toUpperCase().match(/^CVE-\d{4}-\d{4,7}$/);
  if (m && CV.has(m[0])) { location.hash = 'cve-' + m[0]; return; }
  S.gq = q; if (location.hash === '#search') route(); else location.hash = 'search';
});
function renderSearch() {
  const q = S.gq.toLowerCase(), terms = q.split(/\s+/).filter(Boolean), has = t => terms.every(x => t.includes(x));
  const cv = D.cves.filter(c => has(c._t)).slice(0, 30);
  const wu = D.writeups.filter(w => has((w.id + ' ' + w.title + ' ' + w.body).toLowerCase()));
  const nw = D.news.filter(n => has(textOf(n))).slice(0, 15), ct = D.cti.filter(n => has(textOf(n))).slice(0, 15);
  const ac = D.actors.filter(x => has((x.name + ' ' + x.aliases.join(' ') + ' ' + x.desc + ' ' + x.software.join(' ')).toLowerCase())).slice(0, 12);
  $('#detail').innerHTML = `<h1>搜尋「${esc(S.gq)}」</h1><p class="muted">漏洞 ${cv.length}${cv.length === 30 ? '+' : ''} · 報告 ${wu.length} · 新聞 ${nw.length} · CTI ${ct.length} · 組織 ${ac.length}</p>
  ${wu.length ? `<h2>技術分析報告</h2><div class="cards">${wu.map(wcard).join('')}</div>` : ''}
  ${cv.length ? `<h2 style="margin-top:28px">漏洞</h2><div class="tablewrap"><table class="stack"><thead><tr><th>CVE</th><th>廠商／產品</th><th>名稱</th><th>CVSS</th></tr></thead><tbody>${cv.map(c => `<tr><td class="cid"><a href="${href(c.id)}">${esc(c.id)}</a></td><td>${esc(vp(c))}</td><td>${esc(cvName(c))}</td><td>${sevTag(c)}</td></tr>`).join('')}</tbody></table></div>` : ''}
  ${ac.length ? `<h2 style="margin-top:28px">威脅組織</h2><div class="actors" id="s-act">${ac.map(x => `<button type="button" class="actor" data-id="${esc(x.id)}"><span class="id">${esc(x.id)}</span><b>${esc(x.name)}</b><small>${esc(x.aliases.slice(0, 5).join('、'))}</small></button>`).join('')}</div>` : ''}
  ${nw.length ? `<h2 style="margin-top:28px">新聞</h2><ol class="feed">${nw.map(n => feedItem(n)).join('')}</ol>` : ''}
  ${ct.length ? `<h2 style="margin-top:28px">CTI 報告</h2><ol class="feed">${ct.map(n => feedItem(n)).join('')}</ol>` : ''}
  ${!(cv.length + wu.length + nw.length + ct.length + ac.length) ? '<p class="empty">找不到相符的結果。</p>' : ''}`;
  $('#s-act')?.addEventListener('click', e => { const b = e.target.closest('.actor'); if (b) openActor(b.dataset.id); });
}

load();
}
