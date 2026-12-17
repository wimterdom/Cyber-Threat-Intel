#!/usr/bin/env python3
"""每日資安情資更新腳本（僅用 Python 標準函式庫；AI 撰寫報告時才需要 `anthropic` 套件）。

步驟：
  1. CISA KEV（已遭利用漏洞目錄）→ data/cves.json
  2. 以 CVE.org 官方 CVE List V5 記錄補齊 CVSS、CWE、發布日期、參考連結
  3. NVD API：近 N 天新發布的 CRITICAL 漏洞（非 KEV 也收錄）
  4. RSS/Atom（config/feeds.json）→ data/news.json、data/cti.json
  5. （選用）設定 ANTHROPIC_API_KEY 時，為新的 KEV 漏洞自動撰寫技術分析報告
  6. 編譯 content/writeups/**/*.md → data/writeups.json，輸出 data/meta.json

用法：python scripts/update.py [--skip-feeds] [--skip-nvd] [--kev-url URL] [--ai-limit N]
"""
import argparse, concurrent.futures as cf, datetime as dt, email.utils, html, json, os, re, sys
import urllib.request, urllib.error, xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
WRITEUPS = ROOT / "content" / "writeups"
UA = "cyberintel-site-updater/1.0 (+https://github.com)"
KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
]
CVELIST = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{y}/{d}xxx/{id}.json"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SINCE_YEAR = 2021          # 「近 5 年」：保留 2021 年以後加入 KEV 或發布的漏洞
NEWS_KEEP, CTI_KEEP = 1500, 1200
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
log = lambda *a: print(*a, file=sys.stderr, flush=True)


BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"


def get(url, timeout=40, headers=None):
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def load(name, default):
    p = DATA / name
    try:
        return json.loads(p.read_text("utf-8"))
    except Exception:
        return default


def save(name, obj):
    DATA.mkdir(exist_ok=True)
    (DATA / name).write_text(json.dumps(obj, ensure_ascii=False, separators=(",", ":")), "utf-8")


# ---------------------------------------------------------------- CVE 記錄
def pick_cvss(metrics):
    for m in metrics or []:
        for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
            if k in m and m[k].get("baseScore") is not None:
                c = m[k]
                return {"score": c["baseScore"], "sev": c.get("baseSeverity", ""), "vec": c.get("vectorString", ""), "ver": k[4:].replace("_", ".")}
    return None


def summarize_affected(affected):
    """把 CVE 5 的 affected 結構整理成易讀的版本範圍字串。"""
    out = []
    for a in affected[:6]:
        vend, prod = a.get("vendor", ""), a.get("product", "")
        if vend == "n/a":
            vend = ""
        if prod == "n/a":
            prod = ""
        bad, fixed = [], []
        for v in a.get("versions", [])[:40]:
            if v.get("versionType") == "git":
                continue
            ver = str(v.get("version", "")).strip()
            lt, le = v.get("lessThan"), v.get("lessThanOrEqual")
            if ver in ("0", "*", "n/a", "unspecified"):
                ver = ""
            if lt and lt != "*":
                txt = f"{ver} ≤ 版本 < {lt}" if ver else f"< {lt}"
            elif le and le != "*":
                txt = f"{ver} ≤ 版本 ≤ {le}" if ver else f"≤ {le}"
            else:
                txt = ver or "所有版本"
            (fixed if v.get("status") == "unaffected" else bad).append(txt)
        if not bad and a.get("defaultStatus") == "affected":
            bad.append("所有版本")
        if not bad and not fixed:
            continue
        out.append({"vendor": vend, "product": prod, "v": bad[:12], "fixed": fixed[:6],
                    "plat": a.get("platforms", [])[:6]})
    return out


def fetch_cve_record(cid):
    y, n = cid.split("-")[1], int(cid.split("-")[2])
    try:
        d = json.loads(get(CVELIST.format(y=y, d=n // 1000, id=cid), timeout=30))
    except Exception as e:
        return cid, None
    cna = d.get("containers", {}).get("cna", {})
    adp = d.get("containers", {}).get("adp", [])
    cvss = pick_cvss(cna.get("metrics"))
    if not cvss:
        for a in adp:
            cvss = pick_cvss(a.get("metrics"))
            if cvss:
                cvss["by"] = a.get("providerMetadata", {}).get("shortName", "ADP")
                break
    cwes = []
    for src in [cna] + adp:
        for pt in src.get("problemTypes", []):
            for de in pt.get("descriptions", []):
                if de.get("cweId") and de["cweId"] not in cwes:
                    cwes.append(de["cweId"])
    desc = next((x["value"] for x in cna.get("descriptions", []) if x.get("lang", "").startswith("en")), "")
    refs = [r["url"] for r in cna.get("references", [])][:8]
    adv = [r["url"] for r in cna.get("references", []) if set(r.get("tags", [])) & {"vendor-advisory", "patch", "mitigation", "release-notes"}]
    adv = list(dict.fromkeys(adv))[:6]
    aff = summarize_affected(cna.get("affected", []))
    ssvc = {}
    for a in adp:
        for m in a.get("metrics", []):
            o = m.get("other", {})
            if o.get("type") == "ssvc":
                for opt in o["content"].get("options", []):
                    ssvc.update(opt)
    a0 = (cna.get("affected") or [{}])[0]
    return cid, {"vendor_": a0.get("vendor", ""), "product_": a0.get("product", ""), "title_": cna.get("title", ""), "cvss": cvss, "cwe": cwes, "desc": desc[:1500], "refs": refs,
                 "pub": d.get("cveMetadata", {}).get("datePublished", "")[:10], "ssvc": ssvc, "adv": adv, "aff": aff}


def update_kev(cves, kev_url=None):
    kev = None
    for u in ([kev_url] if kev_url else []) + KEV_URLS:
        try:
            kev = json.loads(get(u, timeout=60))
            log(f"KEV: {u} → {kev.get('count')} 筆")
            break
        except Exception as e:
            log(f"KEV 來源失敗 {u}: {e}")
    if not kev:
        return 0
    added = 0
    for v in kev["vulnerabilities"]:
        if v["dateAdded"][:4] < str(SINCE_YEAR):
            continue
        cid = v["cveID"]
        rec = cves.get(cid, {"id": cid})
        if "kev" not in rec:
            added += 1
        notes = [u.strip() for u in re.split(r"\s;\s|\s+", v.get("notes", "")) if u.startswith("http")]
        rec.update({
            "vendor": v["vendorProject"], "product": v["product"], "name": v["vulnerabilityName"],
            "kev": {"added": v["dateAdded"], "due": v.get("dueDate", ""), "ransom": v.get("knownRansomwareCampaignUse") == "Known"},
            "kdesc": v.get("shortDescription", ""), "src": "CISA KEV",
            "action": re.split(r"(?<=\.)\s", v.get("requiredAction", ""))[0][:300],
        })
        rec.setdefault("cwe", v.get("cwes", []))
        rec["notes"] = notes[:6]
        cves[cid] = rec
    return added


def add_extra(cves):
    """config/extra_cves.json：非 KEV 但重大的 CVE。"""
    try:
        ids = json.loads((ROOT / "config" / "extra_cves.json").read_text("utf-8"))["ids"]
    except Exception:
        return 0
    n = 0
    for cid in ids:
        if cid not in cves:
            cves[cid] = {"id": cid, "src": "CVE.org", "vendor": "", "product": "", "name": ""}
            n += 1
    return n


def enrich(cves, force=False):
    todo = [c for c, r in cves.items() if force or "enriched" not in r]
    log(f"補齊 CVE.org 記錄：{len(todo)} 筆")
    with cf.ThreadPoolExecutor(24) as ex:
        for cid, info in ex.map(fetch_cve_record, todo):
            r = cves[cid]
            if info:
                for k in ("vendor", "product"):
                    if not r.get(k) and info.get(k + "_") not in (None, "", "n/a"):
                        r[k] = info[k + "_"]
                if not r.get("name"):
                    r["name"] = info.get("title_") or info.get("desc", "")[:120]
                r.update({k: v for k, v in info.items() if not k.endswith("_") and v not in (None, "", [], {})})
                r["enriched"] = 1
    return len(todo)


DELTALOG = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"


def recheck_updated_cves(cves, since):
    """CVE.org 的 deltaLog（近 30 天異動）：已收錄、且在 since 之後被更新過的 CVE 重新抓取（CVSS、CWE、受影響版本、參考連結可能有變）。"""
    d = json.loads(get(DELTALOG, timeout=90))
    ids = set()
    for ch in d:
        if ch.get("fetchTime", "") < since:
            continue
        for x in ch.get("updated", []) + ch.get("new", []):
            if x.get("cveId") in cves:
                ids.add(x["cveId"])
    for cid in ids:
        cves[cid].pop("enriched", None)
    log(f"CVE.org 已更新的既有 CVE：{len(ids)} 筆")
    return len(ids)


def nvd_recent(cves, days=3):
    """NVD API 2.0：近 days 天發布、CVSS v3 為 CRITICAL 的漏洞。"""
    end = dt.datetime.now(dt.timezone.utc)
    start = end - dt.timedelta(days=days)
    fmt = lambda t: t.strftime("%Y-%m-%dT%H:%M:%S.000")
    url = f"{NVD}?pubStartDate={fmt(start)}&pubEndDate={fmt(end)}&cvssV3Severity=CRITICAL&resultsPerPage=200"
    hdr = {"apiKey": os.environ["NVD_API_KEY"]} if os.environ.get("NVD_API_KEY") else None
    d = json.loads(get(url, timeout=60, headers=hdr))
    n = 0
    for it in d.get("vulnerabilities", []):
        c = it["cve"]
        cid = c["id"]
        if cid in cves:
            continue
        m = c.get("metrics", {})
        cv = None
        for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
            if m.get(k):
                x = m[k][0]["cvssData"]
                cv = {"score": x["baseScore"], "sev": x.get("baseSeverity", "CRITICAL"), "vec": x.get("vectorString", ""), "ver": x.get("version", "")}
                break
        cwes = [de["value"] for w in c.get("weaknesses", []) for de in w.get("description", []) if de["value"].startswith("CWE-")]
        desc = next((x["value"] for x in c.get("descriptions", []) if x["lang"] == "en"), "")
        cves[cid] = {"id": cid, "name": desc[:120], "desc": desc[:1500], "cvss": cv, "cwe": cwes,
                     "pub": c.get("published", "")[:10], "refs": [r["url"] for r in c.get("references", [])][:8],
                     "src": "NVD", "vendor": "", "product": ""}
        n += 1
    return n


# ---------------------------------------------------------------- RSS
def strip_html(s):
    s = re.sub(r"<[^>]+>", " ", s or "")
    return re.sub(r"\s+", " ", html.unescape(s)).strip()


def parse_date(s):
    if not s:
        return ""
    s = s.strip()
    try:
        return email.utils.parsedate_to_datetime(s).astimezone(dt.timezone.utc).strftime("%Y-%m-%d")
    except Exception:
        pass
    m = re.match(r"(\d{4}-\d{2}-\d{2})", s)
    return m.group(1) if m else ""


_BAD_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_BARE_AMP = re.compile(r"&(?!(?:[A-Za-z][A-Za-z0-9]{1,31}|#[0-9]{1,7}|#x[0-9A-Fa-f]{1,6});)")


def parse_feed(raw):
    head = raw[:600].lstrip().lower()
    if head.startswith(b"<!doctype html") or head.startswith(b"<html"):
        raise ValueError("回傳的是 HTML 網頁而非 RSS/Atom（feed 網址可能已失效或被轉址）")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        # 容錯：移除 XML 不允許的控制字元、把未跳脫的 & 改成 &amp;、補上常見 HTML 實體
        txt = raw.decode("utf-8", "replace")
        txt = _BAD_XML.sub("", txt)
        txt = _BARE_AMP.sub("&amp;", txt)
        for ent, ch in (("&nbsp;", "&#160;"), ("&ndash;", "&#8211;"), ("&mdash;", "&#8212;"), ("&rsquo;", "&#8217;"),
                        ("&lsquo;", "&#8216;"), ("&rdquo;", "&#8221;"), ("&ldquo;", "&#8220;"), ("&hellip;", "&#8230;"),
                        ("&copy;", "&#169;"), ("&reg;", "&#174;"), ("&trade;", "&#8482;")):
            txt = txt.replace(ent, ch)
        root = ET.fromstring(txt.encode("utf-8"))
    items = []
    for el in root.iter():
        tag = el.tag.split("}")[-1]
        if tag not in ("item", "entry"):
            continue
        f = {}
        for ch in el:
            t = ch.tag.split("}")[-1]
            if t == "link":
                f.setdefault("link", ch.get("href") or (ch.text or "").strip())
            elif t in ("title", "description", "summary", "content", "encoded", "pubDate", "published", "updated", "date"):
                f.setdefault(t, ch.text or "")
        items.append({
            "title": strip_html(f.get("title")),
            "url": (f.get("link") or "").strip(),
            "date": parse_date(f.get("pubDate") or f.get("published") or f.get("date") or f.get("updated")),
            "summary": strip_html(f.get("description") or f.get("summary") or f.get("content") or f.get("encoded"))[:420],
        })
    return items


def fetch_feeds(kind, feeds, existing, status):
    by_url = {x["url"]: x for x in existing}
    try:  # 人工精選的種子資料（pin=1，永久保留）
        for x in json.loads((ROOT / "config" / f"seed_{kind}.json").read_text("utf-8")):
            x.setdefault("cves", sorted(set(CVE_RE.findall(x["title"] + " " + x["summary"]))))
            by_url[x["url"]] = {**by_url.get(x["url"], {}), **x, "pin": 1}
    except FileNotFoundError:
        pass
    for fd in feeds:
        try:
            items, err = None, None
            for u in [fd["url"], *fd.get("fallback", [])]:  # 主網址失敗時依序嘗試備援網址
                try:
                    items = parse_feed(get(u, timeout=30, headers={"User-Agent": BROWSER_UA, "Accept": "application/rss+xml, application/atom+xml, application/xml;q=0.9, */*;q=0.5"}))
                    break
                except Exception as e:
                    err = f"{u}：{e}"
            if items is None:
                raise RuntimeError(err)
            if fd.get("max"):
                items = items[: fd["max"]]
            kw = fd.get("keywords")
            n = upd = 0
            for it in items:
                if not it["url"] or not it["title"]:
                    continue
                if kw and not any(k.lower() in (it["title"] + it["summary"]).lower() for k in kw):
                    continue
                text = it["title"] + " " + it["summary"]
                rec = {**it, "source": fd["org"], "authority": fd["authority"],
                       "cves": sorted(set(CVE_RE.findall(text)))[:10], "auto": 1}
                if kind == "news":
                    rec["region"] = fd.get("region", "國際")
                old = by_url.get(it["url"])
                if old is None:
                    n += 1
                elif any(old.get(k) != rec.get(k) for k in ("title", "summary", "date")):
                    upd += 1      # 來源修改過標題、摘要或日期的既有項目，以最新內容覆蓋
                by_url[it["url"]] = {**(old or {}), **rec}
            status.append({"feed": fd["name"], "ok": True, "items": len(items), "new": n, "updated": upd})
            log(f"[{kind}] {fd['name']}: {len(items)} 則（新增 {n}）")
        except Exception as e:
            status.append({"feed": fd["name"], "ok": False, "error": str(e)[:160]})
            log(f"[{kind}] {fd['name']} 失敗：{e}")
    out = sorted(by_url.values(), key=lambda x: x.get("date", ""), reverse=True)
    cutoff = f"{SINCE_YEAR}-01-01"
    pins = [x for x in out if x.get("pin")]
    rest = [x for x in out if not x.get("pin") and x.get("date", "9") >= cutoff][: NEWS_KEEP if kind == "news" else CTI_KEEP]
    return sorted(pins + rest, key=lambda x: x.get("date", ""), reverse=True)


# ---------------------------------------------------------------- ICSDA 資安日報與台灣事件時間軸
ICSDA = "https://icsda.org.tw"
DAILY_KEEP_DAYS = 120


def get_icsda(url, timeout=40):
    return get(url, timeout=timeout, headers={"User-Agent": BROWSER_UA, "Accept-Language": "zh-TW,zh;q=0.9"})


def parse_daily_post(html_text):
    """解析一篇 ICSDA「資安漏洞與個資外洩日報」：以 id="news-N" 切分各則焦點。"""
    items = []
    marks = list(re.finditer(r'id=["\']news-(\d+)["\']', html_text))
    for i, m in enumerate(marks):
        start = html_text.rfind("<", 0, m.start())
        end = marks[i + 1].start() if i + 1 < len(marks) else len(html_text)
        end = min(end, html_text.find("今日總結", start) if html_text.find("今日總結", start) > 0 else end)
        blk = html_text[start:end]
        h = re.search(r"<h[1-4][^>]*>(.*?)</h[1-4]>", blk, re.S)
        title = strip_html(h.group(1)) if h else ""
        title = re.sub(r"^[🔹\s]+", "", title)
        cat = ""
        mt = re.match(r"(.*?)\s*[–—-]\s*(資安漏洞警報|重大資安新聞|[^–—-]{2,10})$", title)
        if mt:
            title, cat = mt.group(1).strip(), mt.group(2).strip()
        text = strip_html(blk)
        risk = next((r for r in ("高危", "中危", "低危") if r in text[:400]), "")
        one = ""
        mo = re.search(r"一句話[：:]\s*(.+?)(?:📰|📌|🔍|$)", text)
        if mo:
            one = mo.group(1).strip()[:300]
            if one.startswith("請參閱"):
                one = ""
        summ = ""
        ms = re.search(r"事件摘要\s*(.+?)(?:🔍|💬|🎯|🛡|📝|詳細內容|小編觀點|$)", text)
        if ms:
            summ = ms.group(1).strip()[:600]
        src, srcurl, sdate = "", "", ""
        ma = re.search(r'📰\s*<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', blk, re.S) or \
             re.search(r'<a[^>]+href=["\'](https?://(?!icsda\.org\.tw)[^"\']+)["\'][^>]*>(.*?)</a>', blk, re.S)
        if ma:
            srcurl, src = html.unescape(ma.group(1)), strip_html(ma.group(2))
        md_ = re.search(r"📅\s*(\d{4})[/.-](\d{1,2})[/.-](\d{1,2})", text)
        if md_:
            sdate = f"{md_.group(1)}-{int(md_.group(2)):02d}-{int(md_.group(3)):02d}"
        tags = re.findall(r"🏷️?\s*([^\s🏷️⚡📋📚📰]{2,12})", text[:600])[:4]
        if title:
            items.append({"n": int(m.group(1)), "title": title, "cat": cat, "risk": risk, "one": one,
                          "sum": summ, "src": src, "srcurl": srcurl, "sdate": sdate, "tags": tags,
                          "cves": sorted(set(CVE_RE.findall(text)))[:8]})
    # 同一 news-N 可能出現在目錄與內文：保留資訊最多的一筆
    best = {}
    for it in items:
        if it["n"] not in best or len(it["one"] + it["sum"]) > len(best[it["n"]]["one"] + best[it["n"]]["sum"]):
            best[it["n"]] = it
    return [best[k] for k in sorted(best)]


def fetch_icsda_daily(existing, status):
    by_date = {d["date"]: d for d in existing}
    try:
        cats = json.loads(get_icsda(f"{ICSDA}/wp-json/wp/v2/categories?slug=security-news"))
        cid = cats[0]["id"]
        posts = json.loads(get_icsda(f"{ICSDA}/wp-json/wp/v2/posts?categories={cid}&per_page=100&_fields=date,link,title,content"))
        n = upd = 0
        for p in posts:
            date = p["date"][:10]
            items = parse_daily_post(p["content"]["rendered"])
            if not items:
                continue
            rec = {"date": date, "title": strip_html(p["title"]["rendered"]), "url": p["link"], "items": items}
            if date not in by_date:
                n += 1
            elif by_date[date] != rec:
                upd += 1          # 來源已修改的既有日報，以最新內容取代
            by_date[date] = rec
        status.append({"feed": "ICSDA 每日資安日報", "ok": True, "items": len(posts), "new": n, "updated": upd})
    except Exception as e:
        status.append({"feed": "ICSDA 每日資安日報", "ok": False, "error": str(e)[:160]})
        log(f"ICSDA 日報失敗：{e}")
    cutoff = (dt.date.today() - dt.timedelta(days=DAILY_KEEP_DAYS)).isoformat()
    return sorted((d for d in by_date.values() if d["date"] >= cutoff), key=lambda d: d["date"], reverse=True)


def _unent(v):
    """WordPress 會把內嵌 JSON 的 & 轉成 &#038;，還原 HTML 實體。"""
    if isinstance(v, str):
        return html.unescape(v)
    if isinstance(v, list):
        return [_unent(x) for x in v]
    if isinstance(v, dict):
        return {k: _unent(x) for k, x in v.items()}
    return v


def fetch_icsda_timeline(existing, status):
    """台灣資安事件時間軸：頁面內嵌 <script type="application/json" data-twtl-data>。"""
    years = {y["year"]: y for y in existing.get("years", [])} if isinstance(existing, dict) else {}
    sectors = existing.get("sectors", {}) if isinstance(existing, dict) else {}
    this = dt.date.today().year
    ok = upd = 0
    for y in range(SINCE_YEAR, this + 1):       # 每次都重抓所有年度，來源修改過的舊事件也會更新
        data = None
        for url in (f"{ICSDA}/wp-json/wp/v2/pages?slug=tw-incidents-{y}&_fields=content", f"{ICSDA}/tw-incidents-{y}/"):
            try:
                raw = get_icsda(url).decode("utf-8", "replace")
                if raw.lstrip().startswith("["):
                    pages = json.loads(raw)
                    if not pages:
                        continue
                    raw = pages[0]["content"]["rendered"]
                m = re.search(r'<script[^>]*data-twtl-data[^>]*>(.*?)</script>', raw, re.S)
                if m:
                    data = json.loads(html.unescape(m.group(1)) if "&quot;" in m.group(1) else m.group(1))
                    break
            except Exception as e:
                log(f"時間軸 {y} {url}: {e}")
        if not data:
            continue
        sectors.update(data.get("sectors", {}))
        evs = []
        for e in data.get("events", []):
            evs.append(_unent({k: e[k] for k in ("d", "org", "sub", "st", "sec", "sum", "src", "aff", "mops", "note", "chain", "lab") if k in e}))
        old = years.get(y, {}).get("events")
        if old is not None and old != evs:
            upd += 1
        years[y] = {"year": y, "generated": data.get("generated", ""), "url": f"{ICSDA}/tw-incidents-{y}/", "events": evs}
        ok += 1
    status.append({"feed": "ICSDA 台灣資安事件時間軸", "ok": ok > 0, "new": ok, "updated": upd, **({} if ok else {"error": "無法取得時間軸資料"})})
    return {"sectors": sectors, "years": sorted(years.values(), key=lambda y: y["year"], reverse=True)}


# ---------------------------------------------------------------- ICSDA 威脅情報儀表板
THREAT_PAGE = ICSDA + "/%e5%a8%81%e8%84%85%e6%83%85%e5%a0%b1%e5%84%80%e8%a1%a8%e6%9d%bf/"
THREAT_KEEP_DAYS = 30
THREAT_EV_KEYS = ("event_id", "time", "type", "category", "risk", "status", "is_tw", "is_tw_victim", "misp_url", "external_urls", "updated_ts")


def fetch_icsda_threat(existing, status):
    """ICSDA 威脅情報儀表板（MISP）：頁面以 /wp-json/misp/v1/stats/dashboard 載入資料，網路監測另走 /wp-json/icsda/v1/netmon。
    儀表板只給當下快照，事件清單以 event_id 合併累積，保留近 30 天。"""
    out = dict(existing) if isinstance(existing, dict) else {}
    try:
        raw = json.loads(get_icsda(f"{ICSDA}/wp-json/misp/v1/stats/dashboard", timeout=60))
        d = raw.get("data") if isinstance(raw, dict) else None
        if not isinstance(d, dict) or not isinstance(d.get("summary"), dict):
            raise ValueError("儀表板回應格式不符")
        d = _unent(d)
        evs = {e["event_id"]: e for e in out.get("events", []) if e.get("event_id")}
        new = upd = 0
        for t in d.get("recent_threats") or []:
            if not isinstance(t, dict) or not t.get("event_id") or t.get("is_feed_dump"):
                continue
            e = {k: t[k] for k in THREAT_EV_KEYS if k in t}
            e["external_urls"] = list(dict.fromkeys(u for u in (e.get("external_urls") or []) if isinstance(u, str) and u.startswith("http")))[:20]
            if e["event_id"] not in evs:
                new += 1
            elif evs[e["event_id"]] != e:
                upd += 1          # 來源更新了既有事件（風險、狀態、連結等）
            evs[e["event_id"]] = e
        cutoff = (dt.date.today() - dt.timedelta(days=THREAT_KEEP_DAYS)).isoformat()
        keep = sorted((e for e in evs.values() if str(e.get("time", ""))[:10] >= cutoff),
                      key=lambda e: (str(e.get("time", "")), e.get("updated_ts") or 0, e["event_id"]), reverse=True)
        now = dt.datetime.now(dt.timezone(dt.timedelta(hours=8)))
        out.update({"fetched": now.strftime("%Y-%m-%d %H:%M"), "url": THREAT_PAGE,
                    "summary": d.get("summary", {}), "threat_types": d.get("threat_types") or {}, "trend": d.get("trend") or {},
                    "attack_sources": d.get("attack_sources") or [], "darkweb": d.get("darkweb_leaks") or {},
                    "ai": d.get("ai_threats") or {}, "events": keep[:1500]})
        for k in ("ioc_types", "industries", "malware_families", "apt_activities"):
            if d.get(k):
                out[k] = d[k]
        status.append({"feed": "ICSDA 威脅情報儀表板", "ok": True, "items": len(d.get("recent_threats") or []), "new": new, "updated": upd})
    except Exception as e:
        status.append({"feed": "ICSDA 威脅情報儀表板", "ok": False, "error": str(e)[:160]})
        log(f"ICSDA 威脅情報失敗：{e}")
    try:
        nm = _unent(json.loads(get_icsda(f"{ICSDA}/wp-json/icsda/v1/netmon")))
        if isinstance(nm, dict) and "summary" in nm:
            out["netmon"] = {k: nm.get(k) for k in ("summary", "infra", "outages", "events", "cables", "_received_at")}
    except Exception as e:
        log(f"ICSDA 網路監測失敗：{e}")
    return out


# ---------------------------------------------------------------- AI 技術報告（選用）
AI_SYSTEM = """你是資深漏洞研究員，以繁體中文（台灣用語）撰寫漏洞「技術報告」，讀者是想理解漏洞為什麼會發生、如何被觸發的研究員。
網站另有漏洞資料庫頁面負責：漏洞介紹、嚴重程度、受影響版本、修補狀態、一般偵測與緩解，報告中不要重複，嚴重程度與版本最多一行帶過。
只寫查得到依據的內容；不確定之處標明「推測」或「公開技術細節有限」，不可捏造函式名稱、版本或程式碼。
只做分析：可說明根因、資料流、修補差異與概念層級的利用鏈，不得提供武器化 exploit、完整 PoC 酬載、可直接使用的攻擊指令或 shellcode。
輸出 Markdown（不要輸出 front matter），章節依序為：
## 背景與元件架構
## 根因分析
## 程式碼分析（修補前後關鍵程式碼或示意碼，標明出處或「示意」）
## 觸發條件與利用原語
## ATT&CK 對應
## 修補分析
## 以根因為基礎的偵測思路
## 參考資料"""


def ai_writeups(cves, limit):
    if not os.environ.get("ANTHROPIC_API_KEY") or limit <= 0:
        return 0
    try:
        import anthropic
    except ImportError:
        log("未安裝 anthropic 套件，略過 AI 報告")
        return 0
    have = {p.stem for p in WRITEUPS.rglob("*.md")}
    cand = sorted((r for r in cves.values() if r.get("kev") and r["id"] not in have),
                  key=lambda r: r["kev"]["added"], reverse=True)[:limit]
    client = anthropic.Anthropic()
    model = os.environ.get("WRITEUP_MODEL", "claude-opus-5-5")
    n = 0
    for r in cand:
        facts = json.dumps({k: r.get(k) for k in ("id", "vendor", "product", "name", "kdesc", "desc", "cvss", "cwe", "pub", "kev", "refs", "notes")}, ensure_ascii=False)
        try:
            with client.beta.messages.stream(
                model=model, max_tokens=16000,
                betas=["server-side-fallback-2026-07-01"], fallbacks="default",
                output_config={"effort": "medium"},
                system=AI_SYSTEM,
                messages=[{"role": "user", "content": f"請為以下漏洞撰寫技術分析報告。官方資料：\n{facts}"}],
            ) as stream:
                msg = stream.get_final_message()
        except anthropic.RateLimitError as e:
            log(f"AI 速率限制，停止：{e}")
            break
        except anthropic.APIStatusError as e:
            log(f"AI 錯誤 {r['id']}: {e.status_code}")
            continue
        except anthropic.APIConnectionError as e:
            log(f"AI 連線錯誤：{e}")
            break
        if msg.stop_reason == "refusal":
            log(f"AI 拒絕撰寫 {r['id']}，略過")
            continue
        body = "".join(b.text for b in msg.content if b.type == "text").strip()
        if len(body) < 400:
            continue
        title = f"{r['id']} {r.get('vendor','')} {r.get('product','')}".strip()
        fm = (f"---\nid: {r['id']}\ntitle: {json.dumps(title, ensure_ascii=False)}\nauthor: AI 輔助撰寫（{model}），未經人工審閱\n"
              f"date: {dt.date.today().isoformat()}\nai: true\n---\n\n")
        (WRITEUPS / "auto").mkdir(parents=True, exist_ok=True)
        (WRITEUPS / "auto" / f"{r['id']}.md").write_text(fm + body + "\n", "utf-8")
        n += 1
        log(f"AI 報告完成：{r['id']}")
    return n


def compile_writeups():
    out = []
    for p in sorted(WRITEUPS.rglob("*.md")):
        txt = p.read_text("utf-8")
        meta, body = {}, txt
        m = re.match(r"---\n(.*?)\n---\n", txt, re.S)
        if m:
            body = txt[m.end():]
            for line in m.group(1).splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    v = v.strip()
                    if v.startswith("[") or v.startswith('"'):
                        try:
                            v = json.loads(v)
                        except Exception:
                            pass
                    meta[k.strip()] = v
        meta.setdefault("id", p.stem)
        meta["ai"] = str(meta.get("ai", "")).lower() == "true"
        meta["body"] = body.strip()
        out.append(meta)
    save("writeups.json", out)
    return len(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-feeds", action="store_true")
    ap.add_argument("--skip-nvd", action="store_true")
    ap.add_argument("--kev-url")
    ap.add_argument("--reenrich", action="store_true")
    ap.add_argument("--ai-limit", type=int, default=int(os.environ.get("AI_WRITEUP_LIMIT", "5")))
    ap.add_argument("--only", choices=["threat", "icsda"], default=os.environ.get("UPDATE_ONLY") or None,
                    help="只更新指定項目（threat＝ICSDA 威脅情報儀表板；icsda＝ICSDA 日報、台灣資安事件時間軸與威脅情報）")
    a = ap.parse_args()

    meta = load("meta.json", {})
    status = []
    if a.only in ("threat", "icsda"):
        # ICSDA 時間軸一天會重新產生好幾次（實測約 08:20、12:20、23:20 台北），
        # 07:13 的完整更新只抓得到前一晚的版本，所以白天另外補抓 ICSDA 三項來源。
        counts = meta.setdefault("counts", {})
        if a.only == "icsda":
            daily = fetch_icsda_daily(load("daily.json", []), status)
            save("daily.json", daily)
            counts["daily"] = len(daily)
            tl = fetch_icsda_timeline(load("timeline.json", {}), status)
            save("timeline.json", tl)
            counts["timeline"] = sum(len(y["events"]) for y in tl.get("years", []))
        th = fetch_icsda_threat(load("threat.json", {}), status)
        save("threat.json", th)
        counts["threat"] = len(th.get("events", []))
        meta["threat_updated"] = th.get("fetched", "")
        names = {f["feed"] for f in status}
        meta["feeds"] = [f for f in meta.get("feeds", []) if f.get("feed") not in names] + status
        meta["icsda_updated"] = dt.datetime.now(dt.timezone(dt.timedelta(hours=8))).strftime("%Y-%m-%d %H:%M")
        save("meta.json", meta)
        log(json.dumps(status, ensure_ascii=False))
        return
    cves = {r["id"]: r for r in load("cves.json", [])}
    new_kev = update_kev(cves, a.kev_url)
    add_extra(cves)
    new_nvd = 0
    if not a.skip_nvd:
        try:
            new_nvd = nvd_recent(cves)
            status.append({"feed": "NVD API（近 3 日 Critical）", "ok": True, "new": new_nvd})
        except Exception as e:
            status.append({"feed": "NVD API（近 3 日 Critical）", "ok": False, "error": str(e)[:160]})
            log(f"NVD 失敗：{e}")
    n_re = 0
    try:
        since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S")
        since = min(since, meta.get("cve_rechecked", since))
        n_re = recheck_updated_cves(cves, since)
        status.append({"feed": "CVE.org 既有漏洞異動重抓", "ok": True, "new": 0, "updated": n_re})
        meta["cve_rechecked"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    except Exception as e:
        status.append({"feed": "CVE.org 既有漏洞異動重抓", "ok": False, "error": str(e)[:160]})
        log(f"deltaLog 失敗：{e}")
    enrich(cves, a.reenrich)
    keep = [r for r in cves.values() if (r.get("kev", {}).get("added") or r.get("pub") or "0") >= str(SINCE_YEAR)]
    keep.sort(key=lambda r: (r.get("kev", {}).get("added") or r.get("pub") or ""), reverse=True)
    save("cves.json", keep)

    cfg = json.loads((ROOT / "config" / "feeds.json").read_text("utf-8"))
    if a.skip_feeds:
        cfg = {"news": [], "cti": []}
    save("news.json", fetch_feeds("news", cfg["news"], load("news.json", []), status))
    save("cti.json", fetch_feeds("cti", cfg["cti"], load("cti.json", []), status))
    if not a.skip_feeds:
        save("daily.json", fetch_icsda_daily(load("daily.json", []), status))
        save("timeline.json", fetch_icsda_timeline(load("timeline.json", {}), status))
        th = fetch_icsda_threat(load("threat.json", {}), status)
        save("threat.json", th)
        meta["threat_updated"] = th.get("fetched", meta.get("threat_updated", ""))

    n_ai = ai_writeups({r["id"]: r for r in keep}, a.ai_limit)
    n_w = compile_writeups()
    now = dt.datetime.now(dt.timezone(dt.timedelta(hours=8)))
    meta.update({"updated": now.strftime("%Y-%m-%d %H:%M"), "tz": "Asia/Taipei", "counts": {
        "cves": len(keep), "news": len(load("news.json", [])), "cti": len(load("cti.json", [])),
        "actors": len(load("actors.json", [])), "writeups": n_w,
        "daily": len(load("daily.json", [])), "timeline": sum(len(y["events"]) for y in load("timeline.json", {}).get("years", [])),
        "threat": len(load("threat.json", {}).get("events", []))},
        "last_run": {"new_kev": new_kev, "new_nvd": new_nvd, "cve_rechecked": n_re, "ai_writeups": n_ai}})
    if status:
        meta["feeds"] = status
    save("meta.json", meta)
    log(json.dumps(meta["counts"], ensure_ascii=False), meta["last_run"])


if __name__ == "__main__":
    main()
