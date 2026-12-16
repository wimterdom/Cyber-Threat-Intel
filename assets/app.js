{
const $ = (s, r = document) => r.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmtN = n => Number(n).toLocaleString('zh-TW');
const PAGE = 50;
const D = { meta: {}, cves: [], writeups: [], news: [], cti: [], actors: [], daily: [], timeline: {}, threat: {} };
const S = { cPage: 1, nPage: 1, tPage: 1, thPage: 1, gq: '' };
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
  const names = ['meta', 'cves', 'writeups', 'news', 'cti', 'actors', 'daily', 'timeline', 'threat'];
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
const whref = id => '#wu-' + id;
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
const VIEWS = ['overview', 'cves', 'writeups', 'daily', 'timeline', 'threat', 'news', 'cti', 'actors', 'about'];
function show(v) {
  document.querySelectorAll('.view').forEach(s => s.hidden = s.id !== 'v-' + v);
  document.querySelectorAll('#tabs a').forEach(a => a.classList.toggle('on', a.dataset.v === v || (v === 'detail' && a.dataset.v === (S.from || ''))));
  curView = v;
}
function route() {
  if (!D.cves.length) return;
  const h = decodeURIComponent(location.hash.slice(1)) || 'overview';
  closeModal();
  if (h.startsWith('cve-')) { S.from = 'cves'; show('detail'); renderVuln(h.slice(4)); window.scrollTo(0, 0); return; }
  if (h.startsWith('wu-')) { S.from = 'writeups'; show('detail'); renderReport(h.slice(3)); window.scrollTo(0, 0); return; }
  if (h.startsWith('daily')) { S.from = 'daily'; show('daily'); renderDaily(h.slice(6)); window.scrollTo(0, 0); return; }
  if (h === 'search') { S.from = ''; show('detail'); renderSearch(); window.scrollTo(0, 0); return; }
  const v = VIEWS.includes(h) ? h : 'overview';
  S.from = v; show(v); window.scrollTo(0, 0);
  ({ overview: renderOverview, cves: renderCves, writeups: renderWriteups, daily: () => renderDaily(''), timeline: renderTimeline, threat: renderThreat, news: renderNews, cti: renderCti, actors: renderActors, about: renderAbout })[v]();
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
  const kev = D.cves.filter(c => c.kev), T = D.threat || {}, ts = T.summary || {}, TL = D.timeline || {}, Y = (TL.years || [])[0];
  const now = new Date(), yr = now.getFullYear(), md_ = `${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}`;
  const thisY = kev.filter(c => c.kev.added.startsWith(yr)).length;
  const lastY = kev.filter(c => c.kev.added.startsWith(yr - 1) && c.kev.added.slice(5) <= md_).length;
  const diff = lastY ? Math.round((thisY - lastY) / lastY * 100) : 0;
  const ago = n => { const d = new Date(Date.now() - n * 864e5); return d.toISOString().slice(0, 10); };
  const crit = D.cves.filter(c => sevOf(c) === 'CRITICAL').length, ran = kev.filter(c => c.kev.ransom).length;
  const dl = D.daily[0], dHigh = dl ? dl.items.filter(i => i.risk === '高危').length : 0;
  const tlY = Y ? Y.events : [], tl30 = tlY.filter(e => String(e.d) >= ago(30)).length;
  const n7 = D.news.filter(n => (n.date || '') >= ago(7)).length, c30 = D.cti.filter(n => (n.date || '') >= ago(30)).length;
  $('#h-title').textContent = '資安情資總覽';
  $('#h-sub').textContent = `${yr} 年至今已有 ${fmtN(thisY)} 個漏洞遭實際利用${lastY ? `，比 ${yr - 1} 年同期${diff >= 0 ? '增加' : '減少'} ${Math.abs(diff)}%` : ''}。${ts.weekly_new ? `近 7 日 ICSDA 新增 ${fmtN(ts.weekly_new)} 件威脅事件` : ''}${Y ? `，${Y.year} 年台灣已揭露 ${fmtN(tlY.length)} 起資安事件` : ''}。`;
  $('#o-upd').innerHTML = `資料更新：<b>${esc(D.meta.updated || '—')}</b>（台北時間）<br>每日 07:13 自動更新`;
  const K = [
    [kev.length, '已遭利用漏洞（KEV）', '#cves', `${yr} 年新增 ${fmtN(thisY)}`, 1],
    [crit, 'Critical 等級漏洞', '#cves', `收錄 ${fmtN(D.cves.length)} 個 CVE`],
    [ran, '曾被勒索軟體利用', '#cves', `占 KEV ${kev.length ? Math.round(ran / kev.length * 100) : 0}%`],
    [D.writeups.length, '研究員技術報告', '#writeups', `最新 ${esc(([...D.writeups].sort((a, b) => String(b.date).localeCompare(String(a.date)))[0] || {}).date || '—')}`],
    [dl ? dl.items.length : 0, '今日資安日報', '#daily', dl ? `${esc(dl.date)} · 高危 ${dHigh}` : '尚無資料', 0, dHigh ? 'up' : ''],
    [tlY.length, `${Y ? Y.year : ''} 台灣資安事件`, '#timeline', `近 30 日 ${fmtN(tl30)} 起`],
    [ts.total_events, '威脅事件（30 日）', '#threat', `本週新增 ${ts.weekly_new != null ? fmtN(ts.weekly_new) : '—'}`, 1],
    [ts.high_risk, '高風險威脅', '#threat', ts.total_events ? `占 ${Math.round(ts.high_risk / ts.total_events * 100)}%` : '', 0, 'up'],
    [ts.total_iocs, 'IOC 指標', '#threat', 'ICSDA MISP'],
    [D.news.length, '資安新聞', '#news', `近 7 日 ${fmtN(n7)} 則`],
    [D.cti.length, 'CTI 報告', '#cti', `近 30 日 ${fmtN(c30)} 篇`],
    [D.actors.length, '威脅組織', '#actors', 'MITRE ATT&CK'],
  ];
  $('#kpis').innerHTML = K.map(([b, l, h, sub, hot, cls]) => `<a class="kpi${hot ? ' hot' : ''}" href="${h}"><span>${l}</span><b>${b == null ? '—' : fmtN(b)}</b><em class="${cls || ''}">${sub || ''}</em></a>`).join('');
  drawTrend();
  // threat
  const tr = Object.entries(T.trend || {}).sort((a, b) => a[0].localeCompare(b[0])).slice(-30), mx = Math.max(1, ...tr.map(x => +x[1]));
  const tot = tr.reduce((a, x) => a + +x[1], 0);
  $('#o-th-sub').textContent = tr.length ? `平均每日 ${fmtN(Math.round(tot / tr.length))} 件 · 擷取 ${T.fetched || ''}` : '尚無威脅情報資料';
  $('#o-th-trend').innerHTML = tr.map(([d, v], i) => `<div class="mc"><span class="mb" style="height:${(v / mx * 85).toFixed(1)}%" title="${esc(d)}：${fmtN(v)} 件"></span><small>${(tr.length - 1 - i) % 7 === 0 ? esc(d.slice(5).replace('-', '/')) : ''}</small><b></b></div>`).join('');
  hbars($('#o-th-types'), pairs(T.threat_types).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([k, v]) => [k, v, '#threat']));
  hbars($('#o-th-src'), (T.attack_sources || []).slice(0, 8).map(x => [`${x.country || '未知'}${x.percentage != null ? `（${x.percentage}%）` : ''}`, +x.count || 0]));
  // taiwan incidents
  $('#o-tl-h').textContent = Y ? `${Y.year} 台灣資安事件（每月）` : '台灣資安事件（每月）';
  const mo = Array.from({ length: 12 }, (_, i) => tlY.filter(e => +String(e.d).slice(5, 7) === i + 1).length), mmx = Math.max(1, ...mo);
  $('#o-tl-chart').innerHTML = mo.map((v, i) => `<div class="mc"><span class="mb" style="height:${(v / mmx * 85).toFixed(1)}%" title="${i + 1} 月：${v} 件"></span><small>${i + 1}</small><b>${v || ''}</b></div>`).join('');
  const tlLatest = tlY.slice().sort((a, b) => String(b.d).localeCompare(String(a.d)));
  $('#o-tl').innerHTML = tlLatest.slice(0, 6).map(e => { const st = TST[e.st] || [e.st || '', 'NA']; return `<li><a href="#timeline">${esc(e.org)}</a><small>${esc(e.d)} · ${esc(st[0])} · ${esc((TL.sectors || {})[e.sec] || e.sec || '')}</small></li>`; }).join('') || '<li class="muted">尚無資料</li>';
  hbars($('#o-tl-sec'), count(tlY, e => (TL.sectors || {})[e.sec] || e.sec).slice(0, 8));
  // lists
  $('#o-kev').innerHTML = kev.slice(0, 6).map(c => `<li><a href="${href(c.id)}">${esc(c.id)} · ${esc(vp(c))}</a><small>${esc(c.kev.added)} · ${esc(cvName(c))}</small></li>`).join('');
  $('#o-daily-h').textContent = dl ? `今日資安日報（${dl.date}）` : '今日資安日報';
  $('#o-daily').innerHTML = dl ? dl.items.slice(0, 6).map(it => `<li><a href="#daily-${esc(dl.date)}">${esc(it.title)}</a><small>${esc(it.risk)}${it.src ? ' · ' + esc(it.src) : ''}</small></li>`).join('') : '<li class="muted">尚無日報資料</li>';
  const hi = (T.events || []).filter(e => e.risk === 'high').slice(0, 6);
  $('#o-th').innerHTML = hi.map(e => { const u = (e.external_urls || [])[0]; return `<li>${u ? `<a href="${esc(safeUrl(u))}" target="_blank" rel="noopener">${esc(e.type)}</a>` : `<a href="#threat">${esc(e.type)}</a>`}<small>${esc(String(e.time).slice(0, 10))} · ${esc(e.category || '')}${u ? ' · ' + esc(srcLabel(u)) : ''}</small></li>`; }).join('') || '<li class="muted">尚無資料</li>';
  $('#o-news').innerHTML = D.news.slice(0, 6).map(n => `<li><a href="${esc(safeUrl(n.url))}" target="_blank" rel="noopener">${esc(n.title)}</a><small>${esc(n.date)} · ${esc(n.source)}${n.authority === false ? '（非權威來源）' : ''}</small></li>`).join('');
  $('#o-cti').innerHTML = D.cti.slice(0, 6).map(n => `<li><a href="${esc(safeUrl(n.url))}" target="_blank" rel="noopener">${esc(n.title)}</a><small>${esc(n.date)} · ${esc(n.source)}</small></li>`).join('');
  hbars($('#o-vendors'), count(kev, c => c.vendor).slice(0, 8));
  hbars($('#o-cwe'), count(D.cves, c => (c.cwe || []).slice(0, 1)).slice(0, 8).map(([k, v]) => [`${k} ${(kb(k) || {}).n || ''}`, v]));
  $('#o-writeups').innerHTML = [...D.writeups].sort((a, b) => String(b.date).localeCompare(String(a.date))).slice(0, 6).map(wcard).join('');
  // source status
  const F = D.meta.feeds || [], fd = n => F.find(f => f.feed === n);
  const rss = F.filter(f => !/^(ICSDA|NVD|CVE\.org)/.test(f.feed)), rssOk = rss.filter(f => f.ok).length;
  const nu = f => f ? (f.ok ? `${fmtN(f.new || 0)}${f.updated != null ? ` ／ ${fmtN(f.updated)}` : ''}` : '—') : '—';
  const stc = f => !f ? '<span class="muted">—</span>' : f.ok ? '<span class="st-ok">✓ 正常</span>' : `<span class="st-bad">✕ 失敗</span><br><small class="muted">${esc(f.error || '')}</small>`;
  const lr = D.meta.last_run || {}, latest = arr => (arr.map(x => x.date || '').sort().pop() || '—');
  const rows = [
    ['漏洞資料庫（KEV／NVD／CVE.org）', D.cves.length, D.meta.updated, `${fmtN((lr.new_kev || 0) + (lr.new_nvd || 0))}${lr.cve_rechecked != null ? ` ／ ${fmtN(lr.cve_rechecked)}` : ''}`, stc(fd('NVD API（近 3 日 Critical）') || { ok: true })],
    ['技術分析報告', D.writeups.length, latest(D.writeups), '—', '<span class="st-ok">✓ 正常</span>'],
    ['每日資安日報（ICSDA）', D.daily.length + ' 天', dl ? dl.date : '—', nu(fd('ICSDA 每日資安日報')), stc(fd('ICSDA 每日資安日報'))],
    ['台灣資安事件時間軸（ICSDA）', tlY.length, Y && Y.generated ? Y.generated : D.meta.updated, nu(fd('ICSDA 台灣資安事件時間軸')), stc(fd('ICSDA 台灣資安事件時間軸'))],
    ['威脅情報儀表板（ICSDA）', (T.events || []).length, T.fetched || D.meta.threat_updated, nu(fd('ICSDA 威脅情報儀表板')), stc(fd('ICSDA 威脅情報儀表板'))],
    ['資安新聞', D.news.length, latest(D.news), '—', `<span class="${rssOk === rss.length ? 'st-ok' : 'st-bad'}">RSS ${rssOk}/${rss.length} 正常</span>`],
    ['CTI 報告', D.cti.length, latest(D.cti), '—', `<span class="${rssOk === rss.length ? 'st-ok' : 'st-bad'}">RSS ${rssOk}/${rss.length} 正常</span>`],
    ['威脅組織（MITRE ATT&CK）', D.actors.length, D.meta.updated, '—', '<span class="st-ok">✓ 正常</span>'],
  ];
  $('#o-src tbody').innerHTML = rows.map(([n, c, u, nw, st]) => `<tr><td data-l="資料集">${esc(n)}</td><td data-l="筆數">${typeof c === 'number' ? fmtN(c) : esc(c)}</td><td data-l="最近更新">${esc(u || '—')}</td><td data-l="新增／更新">${nw}</td><td data-l="來源狀態">${st}</td></tr>`).join('');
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
  bind(['#tl-q', '#tl-st', '#tl-sec', '#tl-year'], renderTimeline);
  $('#th-cat').innerHTML += count(D.threat.events || [], e => e.category || '其他').map(([c, n]) => `<option value="${esc(c)}">${esc(c)}（${fmtN(n)}）</option>`).join('');
  bind(['#th-q', '#th-cat', '#th-risk', '#th-tw'], renderThreatList, 'thPage');
  $('#d-risk').addEventListener('input', () => renderDaily((location.hash.match(/daily-([\d-]+)/) || [])[1] || ''));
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
  $('#c-table tbody').innerHTML = rows.length ? rows.map(c => `<tr data-id="${esc(c.id)}"><td class="cid"><a href="${href(c.id)}">${esc(c.id)}</a></td><td>${esc(vp(c)) || '—'}</td><td>${esc(cvName(c))} ${c.kev ? '<span class="tag kev">KEV</span>' : ''}${c.kev && c.kev.ransom ? ' <span class="tag kev">勒索</span>' : ''}${WU.has(c.id) ? ` <a class="tag au" href="${whref(c.id)}">研究報告</a>` : ''}</td><td>${sevTag(c)}</td><td>${esc(c._d)}</td></tr>`).join('') : '<tr><td colspan="5" class="empty">沒有符合條件的漏洞。</td></tr>';
  pager($('#c-pager'), a.length, p, n => { S.cPage = n; renderCves(); });
}
$('#c-table').addEventListener('click', e => { const tr = e.target.closest('tr[data-id]'); if (tr && !e.target.closest('a')) location.hash = 'cve-' + tr.dataset.id; });

/* writeups */
function wcard(w) {
  const c = CV.get(w.id) || {};
  return `<a class="card" href="${whref(w.id)}"><span class="id">${esc(w.id)}${c.cvss ? ' · CVSS ' + esc(c.cvss.score) : ''}</span><h3>${esc(w.title || w.id)}</h3><p>${esc(vp(c))}${w.date ? ' · ' + esc(w.date) : ''}</p><div class="tags">${w.ai ? '<span class="tag ai">AI 輔助</span>' : ''}${(w.tags || []).slice(0, 4).map(t => `<span class="tag">${esc(t)}</span>`).join('')}</div></a>`;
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
const DETECT_RE = /^(偵測與緩解|緩解與偵測|偵測、緩解|偵測與修補)/;
function sections(src) {
  const out = { pre: '', list: [] }; let cur = null;
  String(src || '').split('\n').forEach(l => { const m = l.match(/^##\s+(.*)$/); if (m) { cur = { h: m[1].trim(), b: '' }; out.list.push(cur); } else if (cur) cur.b += l + '\n'; else out.pre += l + '\n'; });
  return out;
}
const join = s => s.pre + s.list.map(x => `## ${x.h}\n${x.b}`).join('');
const VEC = { AV: ['攻擊途徑', { N: '網路（可遠端）', A: '相鄰網路', L: '本機', P: '實體接觸' }], AC: ['攻擊複雜度', { L: '低', H: '高' }], AT: ['攻擊前提', { N: '無', P: '需特定條件' }], PR: ['所需權限', { N: '不需要', L: '低權限', H: '高權限' }], UI: ['使用者互動', { N: '不需要', R: '需要', P: '被動', A: '主動' }], S: ['影響範圍', { U: '不變', C: '跨越安全邊界' }], C: ['機密性衝擊', { N: '無', L: '低', H: '高' }], I: ['完整性衝擊', { N: '無', L: '低', H: '高' }], A: ['可用性衝擊', { N: '無', L: '低', H: '高' }], VC: ['機密性衝擊', { N: '無', L: '低', H: '高' }], VI: ['完整性衝擊', { N: '無', L: '低', H: '高' }], VA: ['可用性衝擊', { N: '無', L: '低', H: '高' }] };
function vecRows(v) { return v.split('/').map(x => x.split(':')).filter(([k]) => VEC[k]).map(([k, val]) => [VEC[k][0], VEC[k][1][val] || val]); }
function vecText(v) {
  const m = Object.fromEntries(v.split('/').map(x => x.split(':')));
  const av = { N: '可從網路遠端攻擊', A: '需在相鄰網路', L: '需本機存取', P: '需實體接觸' }[m.AV] || '';
  const pr = { N: '不需任何權限', L: '需低權限帳號', H: '需高權限帳號' }[m.PR] || '';
  const ui = { N: '不需使用者互動', R: '需使用者互動', P: '需使用者被動互動', A: '需使用者主動互動' }[m.UI] || '';
  return [av, pr, ui].filter(Boolean).join('、');
}
const SEVZH = { CRITICAL: '嚴重', HIGH: '高', MEDIUM: '中', LOW: '低' };
function head(id, x, title, tags, kind) {
  return `<div class="dhead"><div><span class="cid">${esc(id)}</span><h1>${esc(title)}</h1><div class="tags">${tags}</div></div>
    ${kind === 'vuln' ? `<div class="score ${esc(sevOf(x))}"><b>${x.cvss ? esc(Number(x.cvss.score).toFixed(1)) : '—'}</b><small>CVSS ${esc(x.cvss ? x.cvss.ver : '')} · ${esc(x.cvss ? (SEVZH[sevOf(x)] || x.cvss.sev) : '未評分')}</small></div>` : ''}</div>`;
}
function kevTags(x) { return (x.kev ? '<span class="tag kev">CISA KEV 已遭利用</span>' : '') + (x.kev && x.kev.ransom ? '<span class="tag kev">勒索軟體已利用</span>' : ''); }
function refList(x, id) { return [...new Set([...(x.adv || []), ...(x.notes || []), ...(x.refs || []), 'https://nvd.nist.gov/vuln/detail/' + id, 'https://www.cve.org/CVERecord?id=' + id])].filter(u => /^https?:/.test(u)); }
const linkLi = u => `<li><a href="${esc(u)}" target="_blank" rel="noopener">${esc(u.replace(/^https?:\/\//, '').slice(0, 72))}</a></li>`;
function relItems(id, w) { return [...D.news, ...D.cti].filter(n => (n.cves || []).includes(id) || (w && (w.cves || []).some(cc => (n.cves || []).includes(cc)))); }
function dailyHits(id) { const r = []; D.daily.forEach(d => d.items.forEach(it => { if ((it.cves || []).includes(id)) r.push([d, it]); })); return r; }

function renderVuln(id) {
  const c = CV.get(id), w = WU.get(id), el = $('#detail');
  if (!c) { el.innerHTML = `<p class="crumb"><a href="#cves">← 漏洞資料庫</a></p><h1>${esc(id)}</h1><p>資料庫中沒有此 CVE。<a href="https://nvd.nist.gov/vuln/detail/${esc(id)}" target="_blank" rel="noopener">到 NVD 查詢</a>${w ? ` · <a href="#wu-${esc(id)}">閱讀技術分析報告</a>` : ''}</p>`; return; }
  const x = c, cw = (x.cwe || []).map(k => [k, kb(k)]).filter(e => e[1]), k0 = cw[0] && cw[0][1];
  const wsec = w ? sections(w.body) : null, wdet = wsec && wsec.list.find(s => DETECT_RE.test(s.h));
  const sev = sevOf(x), vt = x.cvss && x.cvss.vec ? vecText(x.cvss.vec) : '';
  // 中文簡介
  let intro = `${vp(x) || '此產品'}存在${k0 ? k0.n : '安全'}漏洞`;
  if (x.cvss) intro += `，CVSS ${Number(x.cvss.score).toFixed(1)}（${SEVZH[sev] || sev}）`;
  intro += vt ? `，${vt}。` : '。';
  if (x.kev) intro += `CISA 於 ${x.kev.added} 將其列入已遭利用漏洞目錄（KEV）${x.kev.ransom ? '，並確認曾被勒索軟體攻擊活動使用' : ''}，屬應優先處理的漏洞。`;
  const affRows = (x.aff || []).filter(a => (a.v || []).length || (a.fixed || []).length);
  const adv = x.adv || [];
  const patched = adv.length > 0 || /update|patch|upgrade|更新|修補/i.test(x.action || '');
  const S2 = [];
  S2.push(['intro', '漏洞簡介', `<p>${esc(intro)}</p>${x.kdesc ? `<p class="muted">CISA 描述：${esc(x.kdesc)}</p>` : ''}${x.desc && x.desc !== x.kdesc ? `<p class="muted">CVE.org 官方描述：${esc(x.desc)}</p>` : ''}`]);
  S2.push(['sev', '嚴重程度', `<div class="sevgrid"><div class="score ${esc(sev)}"><b>${x.cvss ? esc(Number(x.cvss.score).toFixed(1)) : '—'}</b><small>${esc(SEVZH[sev] || '未評分')}${x.cvss && x.cvss.by ? ' · 評分：' + esc(x.cvss.by) : ''}</small></div>
    ${x.cvss && x.cvss.vec ? `<div class="tablewrap"><table><tbody>${vecRows(x.cvss.vec).map(([a, b]) => `<tr><th>${esc(a)}</th><td>${esc(b)}</td></tr>`).join('')}</tbody></table><p class="muted" style="font-size:13px"><code>${esc(x.cvss.vec)}</code></p></div>` : '<p class="muted">尚無 CVSS 評分。</p>'}</div>
    ${x.ssvc && Object.keys(x.ssvc).length ? `<p>CISA SSVC 評估：${Object.entries(x.ssvc).map(([a, b]) => `<span class="tag">${esc(a)}：${esc(b)}</span>`).join(' ')}</p>` : ''}
    ${cw.length ? `<p>弱點類型：${cw.map(([k, e]) => `<span class="tag">${esc(k)} ${esc(e.n)}</span>`).join(' ')}</p>` : (x.cwe || []).length ? `<p>弱點類型：${x.cwe.map(k => `<span class="tag">${esc(k)}</span>`).join(' ')}</p>` : ''}`]);
  S2.push(['aff', '影響範圍與版本', affRows.length ? `<div class="tablewrap"><table class="stack"><thead><tr><th>廠商／產品</th><th>受影響版本</th><th>不受影響／已修補</th></tr></thead><tbody>${affRows.map(a => `<tr><td>${esc([a.vendor, a.product].filter(Boolean).join(' '))}${(a.plat || []).length ? `<br><small class="muted">${esc(a.plat.join('、'))}</small>` : ''}</td><td>${(a.v || []).map(esc).join('<br>') || '—'}</td><td>${(a.fixed || []).map(esc).join('<br>') || '—'}</td></tr>`).join('')}</tbody></table></div><p class="muted" style="font-size:14px">版本資料來自 CVE.org 官方記錄，實際範圍以原廠公告為準。</p>` : `<p>${esc(vp(x) || '受影響產品')}。官方記錄未提供結構化的版本範圍，請參閱下方原廠公告。</p>`]);
  S2.push(['patch', '官方修補狀態', `<p><span class="tag ${patched ? 'au' : 'na'}">${patched ? '原廠已發布修補或緩解公告' : '官方記錄中未找到修補公告'}</span></p>
    ${x.action ? `<p>CISA 要求處置：${esc(x.action)}${x.kev && x.kev.due ? `（聯邦機關期限 ${esc(x.kev.due)}）` : ''}</p>` : ''}
    ${adv.length ? `<p>原廠公告與修補：</p><ul>${adv.map(linkLi).join('')}</ul>` : ''}`]);
  const det = wdet ? md(wdet.b).html : `<ul>${['依原廠公告升級至修補版本；無法立即升級時套用原廠提供的緩解措施，並限制服務對外暴露。', ...(k0 ? [k0.d] : []), ...(x.kev ? ['已遭實際利用：修補前後都應檢查入侵跡象（異常帳號、WebShell、可疑排程與對外連線），必要時輪替憑證。'] : [])].map(t => `<li>${esc(t)}</li>`).join('')}</ul>`;
  S2.push(['detect', '偵測與緩解', det]);
  const rel = relItems(id, w), dh = dailyHits(id);
  el.innerHTML = `<p class="crumb"><a href="#cves">← 漏洞資料庫</a></p>
    ${head(id, x, cvName(x), kevTags(x), 'vuln')}
    <dl class="facts">
      <div><dt>廠商／產品</dt><dd>${esc(vp(x)) || '—'}</dd></div>
      <div><dt>CVE 發布</dt><dd>${esc(x.pub || '—')}</dd></div>
      <div><dt>列入 KEV</dt><dd>${x.kev ? esc(x.kev.added) : '未列入'}</dd></div>
      <div><dt>修補狀態</dt><dd>${patched ? '已有原廠公告' : '待確認'}</dd></div>
    </dl>
    <a class="cta" href="#wu-${esc(id)}">${w ? '閱讀研究員技術分析：' + esc(w.title) : '查看漏洞原理分析（依 CWE 類型）'} →</a>
    <div class="dgrid"><article class="prose">${S2.map(([i, t, b]) => `<h2 id="v-${i}">${t}</h2>${b}`).join('')}</article>
    <aside class="side"><nav class="toc" aria-label="章節">${S2.map(([i, t]) => `<a href="#v-${i}" data-jump="v-${i}">${t}</a>`).join('')}</nav>
      ${dh.length ? `<h3>每日資安日報</h3><ul>${dh.map(([d, it]) => `<li><a href="#daily-${esc(d.date)}">${esc(d.date)} ${esc(it.title)}</a></li>`).join('')}</ul>` : ''}
      ${rel.length ? `<h3>相關新聞與報告</h3><ul>${rel.slice(0, 10).map(n => `<li><a href="${esc(safeUrl(n.url))}" target="_blank" rel="noopener">${esc(n.title)}</a> <small class="muted">${esc(n.source)}</small></li>`).join('')}</ul>` : ''}
      <h3>參考資料</h3><ul>${refList(x, id).slice(0, 14).map(linkLi).join('')}</ul></aside></div>`;
  bindJump(el);
}
function autoReport(c) {
  const cw = (c.cwe || []).map(id => [id, kb(id)]).filter(x => x[1]);
  if (!cw.length) return `## 說明\n\n此漏洞的弱點類型${(c.cwe || []).length ? `（${c.cwe.join('、')}）` : ''}尚未收錄於原理分析知識庫，也尚無研究員報告。官方描述：${c.kdesc || c.desc || ''}\n`;
  const [cid, k] = cw[0];
  let s = `## 背景\n\n${c.kdesc || c.desc || ''}\n\n`;
  s += `## 根因分析：${cid} ${k.n}\n\n${k.p}\n\n`;
  if (cw.length > 1) s += `此漏洞同時對應 ${cw.slice(1).map(([i, x]) => `${i} ${x.n}`).join('、')}。\n\n`;
  s += `## 程式碼分析（同類型漏洞示意）\n\n以下為 ${k.n} 的典型有漏洞寫法與修正方式，用來說明根因，並非此產品的實際原始碼。\n\n\`\`\`\n${k.v}\n\`\`\`\n\n`;
  s += `## 觸發條件與利用方式\n\n${k.a}\n\n${k.e}\n\n## ATT&CK 對應\n\n${k.t.map(t => '`' + t + '`').join('、')}\n`;
  return s;
}
function renderReport(id) {
  const c = CV.get(id), w = WU.get(id), el = $('#detail');
  if (!c && !w) { el.innerHTML = `<p class="crumb"><a href="#writeups">← 技術分析報告</a></p><h1>${esc(id)}</h1><p>沒有此 CVE 的資料。</p>`; return; }
  const x = c || { id, cwe: [] };
  let body;
  if (w) { const s = sections(w.body); s.list = s.list.filter(e => !DETECT_RE.test(e.h)); body = join(s); } else body = autoReport(x);
  const { html, toc } = md(body);
  const relCves = w ? (w.cves || []).filter(cc => cc !== id) : [];
  const tags = (w ? (w.ai ? '<span class="tag ai">AI 輔助撰寫・依公開資料</span>' : '<span class="tag au">研究員技術分析</span>') : '<span class="tag">依 CWE 類型自動分析</span>') + (w && w.tags || []).map(t => `<span class="tag">${esc(t)}</span>`).join('');
  el.innerHTML = `<p class="crumb"><a href="#writeups">← 技術分析報告</a></p>
    ${head(id, x, w ? w.title : `${cvName(x)}：原理分析`, tags, 'report')}
    <p class="muted oneline">${esc(vp(x))}${x.cvss ? ` · CVSS ${esc(x.cvss.score)}` : ''}${x.kev ? ` · ${esc(x.kev.added)} 列入 KEV` : ''}${w && w.author ? ` · ${esc(w.author)}` : ''} · <a href="#cve-${esc(id)}">影響版本、修補與緩解 →</a></p>
    <div class="dgrid"><article class="prose">
      ${w ? '' : '<p class="note">此漏洞尚無研究員專屬報告。以下依 CWE 弱點類型說明其根因與典型程式碼，程式碼為同類型漏洞示意。</p>'}
      ${html}</article>
    <aside class="side">${toc.length ? `<nav class="toc" aria-label="章節">${toc.map(([i, t]) => `<a href="#${i}" data-jump="${i}">${esc(t)}</a>`).join('')}</nav>` : ''}
      ${relCves.length ? `<h3>相關 CVE</h3><ul>${relCves.map(cc => `<li>${CV.has(cc) ? `<a href="#cve-${esc(cc)}">${esc(cc)}</a>` : esc(cc)}</li>`).join('')}</ul>` : ''}</aside></div>`;
  bindJump(el);
}
function bindJump(el) { el.querySelectorAll('[data-jump]').forEach(a => a.addEventListener('click', e => { e.preventDefault(); document.getElementById(a.dataset.jump)?.scrollIntoView({ behavior: 'smooth' }); })); }

/* daily */
const RISK = { '高危': 'CRITICAL', '中危': 'HIGH', '低危': 'MEDIUM' };
function renderDaily(date) {
  const ds = D.daily; const el = $('#d-body');
  if (!ds.length) { el.innerHTML = '<p class="empty">尚無日報資料，每日台北時間 07:13 排程執行後會自動匯入。</p>'; $('#d-dates').innerHTML = ''; return; }
  const cur = ds.find(d => d.date === date) || ds[0];
  const rf = $('#d-risk').value;
  $('#d-dates').innerHTML = ds.map(d => `<a href="#daily-${esc(d.date)}" class="${d === cur ? 'on' : ''}">${esc(d.date)}<small>${d.items.length} 則</small></a>`).join('');
  const its = cur.items.filter(it => !rf || it.risk === rf);
  const cnt = r => cur.items.filter(i => i.risk === r).length;
  el.innerHTML = `<div class="dsum"><h2>${esc(cur.date)} 資安日報</h2><p class="muted">高危 ${cnt('高危')} · 中危 ${cnt('中危')} · 低危 ${cnt('低危')} · 資料來源：<a href="${esc(safeUrl(cur.url))}" target="_blank" rel="noopener">ICSDA 每日資安日報</a>（彙整媒體報導，非權威來源）</p></div>
    <ol class="dlist">${its.map(it => `<li><div class="dh"><span class="sev ${RISK[it.risk] || 'NA'}">${esc(it.risk || '—')}</span>${it.cat ? `<span class="tag">${esc(it.cat)}</span>` : ''}${(it.tags || []).map(t => `<span class="tag">${esc(t)}</span>`).join('')}</div>
      <h3><a href="${esc(safeUrl(cur.url))}#news-${esc(it.n)}" target="_blank" rel="noopener">${esc(it.title)}</a></h3>
      ${it.one ? `<p>${esc(it.one)}</p>` : ''}${it.sum && it.sum !== it.one ? `<p class="muted">${esc(it.sum)}</p>` : ''}
      <p class="src">${it.src ? `原始來源：<a href="${esc(safeUrl(it.srcurl))}" target="_blank" rel="noopener">${esc(it.src)}</a>` : ''}${it.sdate ? ` · ${esc(it.sdate)}` : ''}${(it.cves || []).map(cc => CV.has(cc) ? ` · <a href="#cve-${esc(cc)}">${esc(cc)}</a>` : ` · ${esc(cc)}`).join('')}</p></li>`).join('') || '<li class="empty">沒有符合的項目。</li>'}</ol>`;
}

/* timeline */
const TST = { confirmed: ['已確認', 'CRITICAL'], investigating: ['調查中', 'HIGH'], cleared: ['未發現外洩', 'LOW'], claimed: ['駭客宣稱', 'MEDIUM'] };
function renderTimeline() {
  const T = D.timeline || {}, ys = T.years || [], el = $('#tl-body');
  const ysel = $('#tl-year');
  if (!ysel.options.length) ysel.innerHTML = ys.map(y => `<option>${esc(y.year)}</option>`).join('');
  if (!$('#tl-sec').dataset.f) { $('#tl-sec').innerHTML += Object.entries(T.sectors || {}).map(([k, v]) => `<option value="${esc(k)}">${esc(v)}</option>`).join(''); $('#tl-sec').dataset.f = 1; }
  if (!ys.length) { el.innerHTML = '<p class="empty">台灣資安事件時間軸會在每日台北時間 07:13 排程執行時從 ICSDA 匯入；首次部署後，手動執行一次 GitHub Actions 即可看到完整資料。在那之前可先到 <a href="https://icsda.org.tw/tw-incidents-2026/" target="_blank" rel="noopener">ICSDA 原始頁面</a> 查看。</p>'; $('#tl-kpi').innerHTML = ''; $('#tl-chart').innerHTML = ''; return; }
  const Y = ys.find(y => String(y.year) === ysel.value) || ys[0];
  const q = $('#tl-q').value.trim().toLowerCase(), st = $('#tl-st').value, sc = $('#tl-sec').value;
  const all = Y.events.slice().sort((a, b) => String(b.d).localeCompare(String(a.d)));
  const ev = all.filter(e => (!st || e.st === st) && (!sc || e.sec === sc) && (!q || (e.org + ' ' + (e.sub || '') + ' ' + (e.sum || '')).toLowerCase().includes(q)));
  const n = s => all.filter(e => e.st === s).length;
  $('#tl-kpi').innerHTML = [[all.length, `${Y.year} 年事件數`, 1], [n('confirmed'), '已確認'], [n('investigating'), '調查中'], [all.filter(e => e.mops).length, '發布重大訊息（上市櫃）']].map(([b, s, h]) => `<div class="kpi${h ? ' hot' : ''}"><b>${fmtN(b)}</b><span>${s}</span></div>`).join('');
  const mo = Array.from({ length: 12 }, (_, i) => all.filter(e => +String(e.d).slice(5, 7) === i + 1).length);
  const mx = Math.max(1, ...mo);
  $('#tl-chart').innerHTML = mo.map((v, i) => `<div class="mc"><span class="mb" style="height:${(v / mx * 100).toFixed(1)}%" title="${i + 1} 月：${v} 件"></span><small>${i + 1}月</small><b>${v || ''}</b></div>`).join('');
  let lastM = '';
  el.innerHTML = `<p class="muted">共 ${fmtN(ev.length)} 件 · 資料來源：<a href="${esc(safeUrl(Y.url))}" target="_blank" rel="noopener">ICSDA ${esc(Y.year)} 台灣資安事件時間軸</a>${Y.generated ? `（更新 ${esc(Y.generated)}）` : ''}，彙整公開資訊觀測站重大訊息與媒體報導</p>
    <ol class="tl">${ev.map(e => { const m = String(e.d).slice(0, 7); const hd = m !== lastM ? `<li class="tlm">${esc(m.replace('-', ' 年 '))} 月</li>` : ''; lastM = m; const s = TST[e.st] || [e.st || '未分類', 'NA'];
      return hd + `<li class="tle"><time>${esc(String(e.d).slice(5))}</time><div><h3>${esc(e.org)}${e.sub ? ` <small class="muted">${esc(e.sub)}</small>` : ''}</h3><div class="tags"><span class="sev ${s[1]}">${esc(s[0])}</span><span class="tag">${esc((T.sectors || {})[e.sec] || e.sec || '')}</span>${e.mops ? `<span class="tag au">重訊 ${esc(e.mops)}</span>` : ''}${e.aff ? `<span class="tag">影響 ${fmtN(e.aff)}</span>` : ''}</div><p>${esc(e.sum || '')}</p>${e.note ? `<p class="muted">${esc(e.note)}</p>` : ''}${(e.src || []).length ? `<p class="src">${e.src.map(p => Array.isArray(p) ? `<a href="${esc(safeUrl(p[1]))}" target="_blank" rel="noopener">${esc(p[0])}</a>` : '').join(' · ')}</p>` : ''}</div></li>`; }).join('') || '<li class="empty">沒有符合的事件。</li>'}</ol>`;
}

/* threat intel (ICSDA MISP dashboard) */
const TRISK = { high: ['高', 'CRITICAL'], medium: ['中', 'HIGH'], low: ['低', 'LOW'], undefined: ['未分級', 'NA'] };
const SRCL = [[/news\.google\./, '新聞報導'], [/nvd\.nist\.gov/, 'NVD'], [/euvd\.enisa/, 'EUVD'], [/cisa\.gov/, 'CISA'], [/nics\.nat\.gov\.tw/, 'NICS'], [/twcert\.org\.tw/, 'TWCERT/CC'], [/github\.com\/advisories|github\.com\/.+\/security/, 'GitHub Advisory'], [/patchstack\.com/, 'Patchstack'], [/osv\.dev/, 'OSV'], [/ransomlook\.io/, 'RansomLook'], [/wordfence\.com/, 'Wordfence'], [/cve\.org/, 'CVE.org']];
const srcLabel = u => { const m = SRCL.find(([r]) => r.test(u)); return m ? m[1] : ((u.match(/^https?:\/\/(?:www\.)?([^/]+)/i) || [])[1] || '連結'); };
function derived(e) {
  const t = String(e.type), have = (e.external_urls || []).join(' '), out = [];
  (t.toUpperCase().match(/CVE-\d{4}-\d{4,7}/g) || []).filter((x, i, a) => a.indexOf(x) === i).forEach(x => out.push(CV.has(x) ? [x + '（本站）', '#cve-' + x] : [x + '（NVD）', 'https://nvd.nist.gov/vuln/detail/' + x]));
  (t.match(/MAL-\d{4}-\d+/g) || []).forEach(x => { if (!have.includes(x)) out.push([x + '（OSV）', 'https://osv.dev/vulnerability/' + x]); });
  (t.match(/EUVD-\d{4}-\d+/g) || []).forEach(x => { if (!have.includes(x)) out.push([x, 'https://euvd.enisa.europa.eu/vulnerability/' + x]); });
  (t.match(/GHSA(?:-[0-9a-z]{4}){3}/gi) || []).forEach(x => { if (!have.includes(x)) out.push([x, 'https://github.com/advisories/' + x]); });
  return out;
}
const pairs = o => Array.isArray(o) ? o.map(x => Array.isArray(x) ? x : [x.name || x.type || x.country || x.label || '', +(x.count ?? x.value ?? 0)]) : Object.entries(o || {}).map(([k, v]) => [k, +(typeof v === 'object' && v ? (v.count ?? 0) : v)]);
function renderThreat() {
  const T = D.threat || {}, s = T.summary || {};
  if (!s.total_events && !(T.events || []).length) {
    $('#th-kpi').innerHTML = ''; ['#th-trend', '#th-types', '#th-src', '#th-dw', '#th-ai', '#th-net', '#th-pager'].forEach(i => $(i).innerHTML = '');
    $('#th-body').innerHTML = '<p class="empty">威脅情報資料會在每日台北時間 07:13 排程執行時從 ICSDA 匯入，在那之前可先到 <a href="https://icsda.org.tw/%e5%a8%81%e8%84%85%e6%83%85%e5%a0%b1%e5%84%80%e8%a1%a8%e6%9d%bf/" target="_blank" rel="noopener">ICSDA 威脅情報儀表板</a> 查看。</p>';
    return;
  }
  $('#th-sub').innerHTML = `每日台北時間 07:13 匯入 <a href="${esc(safeUrl(T.url))}" target="_blank" rel="noopener">ICSDA 威脅情報儀表板</a>（MISP 情資平台，近 30 日統計）。本站擷取：${esc(T.fetched || '')}${s.last_collected_at ? `，ICSDA 資料截至 ${esc(s.last_collected_at)}` : ''}。`;
  $('#th-kpi').innerHTML = [[s.total_events, '威脅事件', 1], [s.total_iocs, 'IOC 指標'], [s.high_risk, '高風險'], [s.weekly_new, '本週新增']]
    .map(([b, l, h]) => `<div class="kpi${h ? ' hot' : ''}"><b>${b == null ? '—' : fmtN(b)}</b><span>${l}</span></div>`).join('');
  const tr = Object.entries(T.trend || {}).sort((a, b) => a[0].localeCompare(b[0])).slice(-30), mx = Math.max(1, ...tr.map(x => +x[1]));
  const tot = tr.reduce((a, x) => a + +x[1], 0), pk = tr.reduce((a, x) => +x[1] > +a[1] ? x : a, ['', 0]);
  $('#th-trend-sub').textContent = tr.length ? `平均每日 ${fmtN(Math.round(tot / tr.length))} 件，高峰 ${pk[0].slice(5).replace('-', '/')}（${fmtN(pk[1])} 件）。最後一天可能尚未收集完整。` : '';
  $('#th-trend').innerHTML = tr.map(([d, v], i) => `<div class="mc"><span class="mb" style="height:${(v / mx * 85).toFixed(1)}%" title="${esc(d)}：${fmtN(v)} 件"></span><small>${(tr.length - 1 - i) % 5 === 0 ? esc(d.slice(5).replace('-', '/')) : ''}</small><b></b></div>`).join('');
  hbars($('#th-types'), pairs(T.threat_types).sort((a, b) => b[1] - a[1]));
  const src = (T.attack_sources || []).slice(0, 12);
  $('#th-src').closest('section').hidden = !src.length;
  hbars($('#th-src'), src.map(x => [`${x.country || '未知'}${x.percentage != null ? `（${x.percentage}%）` : ''}`, +x.count || 0]));
  const ex = [['ioc_types', 'IOC 指標類型'], ['industries', '受影響產業'], ['malware_families', '惡意程式家族']].find(([k]) => T[k] && pairs(T[k]).length);
  $('#th-extra-wrap').hidden = !ex;
  if (ex) { $('#th-extra-h').textContent = ex[1]; hbars($('#th-extra'), pairs(T[ex[0]]).sort((a, b) => b[1] - a[1]).slice(0, 12)); }
  const dw = T.darkweb || {}, rl = dw.recent_leaks || [];
  $('#th-dw-wrap').hidden = !Object.keys(dw).length;
  $('#th-dw').innerHTML = `<div class="minis">${[[dw.taiwan_related, '台灣相關'], [dw.other_leaks, '其他外洩'], [dw.credential_leaks, '憑證外洩']].filter(x => x[0] != null).map(([v, l]) => `<div class="mini"><b>${fmtN(v)}</b><span>${l}</span></div>`).join('')}</div>
    <ol class="list">${rl.slice(0, 8).map(l => { const r = TRISK[l.risk] || TRISK.undefined; return `<li>${l.url && /^https?:/.test(l.url) ? `<a href="${esc(l.url)}" target="_blank" rel="noopener">${esc(l.title)}</a>` : esc(l.title)}<small><span class="sev ${r[1]}">${r[0]}</span> ${esc(l.date || '')}${l.category ? ' · ' + esc(l.category) : ''}</small></li>`; }).join('') || '<li class="muted">近期無暗網外洩紀錄</li>'}</ol>`;
  const ai = T.ai || {}, bs = ai.by_source || {}, sv = ai.severities || {};
  $('#th-ai-wrap').hidden = !ai.total;
  $('#th-ai').innerHTML = `<div class="minis">${[[ai.total, '總數'], ...Object.entries(bs).map(([k, v]) => [v, k]), [sv.critical, 'Critical'], [sv.high, 'High'], [sv.medium, 'Medium']].filter(x => x[0] != null).map(([v, l]) => `<div class="mini"><b>${fmtN(v)}</b><span>${esc(l)}</span></div>`).join('')}</div><p class="muted">受影響最多的框架</p><div class="hbars" id="th-aifw"></div>`;
  hbars($('#th-aifw'), (ai.top_frameworks || []).slice(0, 5).map(f => [f.name, +f.count || 0]));
  const nm = T.netmon || {}, inf = [...(nm.infra || []), ...(nm.outages || [])].filter((x, i, a) => a.findIndex(y => (y.key || y.service) === (x.key || x.service)) === i), oev = nm.events || [];
  $('#th-net-wrap').hidden = !inf.length && !oev.length;
  $('#th-net').innerHTML = `<div class="minis">${inf.map(x => `<div class="mini"><b>${x.severity ? '⚠' : '✓'} ${x.url && /^https?:/.test(x.url) ? `<a href="${esc(x.url)}" target="_blank" rel="noopener">${esc(x.service)}</a>` : esc(x.service)}</b><span>${esc(x.description || x.indicator || '')}</span>${(x.incidents || []).slice(0, 3).map(i => `<span class="src">· ${i.shortlink && /^https?:/.test(i.shortlink) ? `<a href="${esc(i.shortlink)}" target="_blank" rel="noopener">${esc(i.name)}</a>` : esc(i.name)}</span>`).join('')}</div>`).join('')}</div>
    <ol class="list">${oev.slice(0, 8).map(e => `<li>${e.url && /^https?:/.test(e.url) ? `<a href="${esc(e.url)}" target="_blank" rel="noopener">${esc(e.name || e.code)}</a>` : esc(e.name || e.code)}${e.is_taiwan ? ' <span class="tag kev">台灣</span>' : ''}<small>${esc(String(e.start || '').replace('T', ' ').slice(0, 16))} · ${esc(e.datasource || '')} · 約 ${Math.round((e.duration_s || 0) / 60)} 分鐘 · IODA</small></li>`).join('') || '<li class="muted">近 7 日無網路中斷事件</li>'}</ol>`;
  renderThreatList();
}
function renderThreatList() {
  const evs = (D.threat || {}).events || [];
  const q = $('#th-q').value.trim().toLowerCase(), c = $('#th-cat').value, r = $('#th-risk').value, tw = $('#th-tw').checked;
  const f = evs.filter(e => (!c || (e.category || '其他') === c) && (!r || (e.risk || 'undefined') === r) && (!tw || e.is_tw || e.is_tw_victim) && (!q || String(e.type).toLowerCase().includes(q)));
  const pg = f.slice((S.thPage - 1) * PAGE, S.thPage * PAGE);
  let last = '';
  $('#th-body').innerHTML = `<p class="muted">共 ${fmtN(f.length)} 件（近 30 日累積）· MISP 事件頁需 ICSDA 協會帳號，事件內容由 ICSDA 彙整，非權威來源，請以各原始通報為準。</p>` + (pg.map(e => {
    const d = String(e.time || '').slice(0, 10), hd = d !== last ? `<h3 class="tgroup">${esc(d)}</h3>` : ''; last = d;
    const rk = TRISK[e.risk] || TRISK.undefined, cves = [...new Set(String(e.type).toUpperCase().match(/CVE-\d{4}-\d{4,7}/g) || [])];
    const links = [e.misp_url && /^https?:/.test(e.misp_url) ? `<a href="${esc(e.misp_url)}" target="_blank" rel="noopener">MISP #${esc(e.event_id)}（需協會帳號）</a>` : '', ...(e.external_urls || []).map(u => `<a href="${esc(safeUrl(u))}" target="_blank" rel="noopener">${esc(srcLabel(u))}</a>`), ...derived(e).map(([l, u]) => `<a href="${esc(u)}" ${u[0] === '#' ? '' : 'target="_blank" rel="noopener"'}>${esc(l)}</a>`)].filter(Boolean).join('');
    return hd + `<div class="tev"><div><span class="sev ${rk[1]}">${rk[0]}</span></div><div><div class="dh"><span class="tag">${esc(e.category || '其他')}</span>${e.is_tw || e.is_tw_victim ? '<span class="tag kev">台灣相關</span>' : ''}${e.status ? `<span class="tag">${esc(e.status)}</span>` : ''}</div><h3>${esc(e.type)}</h3>${links ? `<p class="src">相關連結：${links}</p>` : ''}</div></div>`;
  }).join('') || '<p class="empty">沒有符合的事件。</p>');
  pager($('#th-pager'), f.length, S.thPage, p => { S.thPage = p; renderThreatList(); });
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
