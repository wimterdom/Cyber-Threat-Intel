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
    ssvc = {}
    for a in adp:
        for m in a.get("metrics", []):
            o = m.get("other", {})
            if o.get("type") == "ssvc":
                for opt in o["content"].get("options", []):
                    ssvc.update(opt)
    aff = (cna.get("affected") or [{}])[0]
    return cid, {"vendor_": aff.get("vendor", ""), "product_": aff.get("product", ""), "title_": cna.get("title", ""), "cvss": cvss, "cwe": cwes, "desc": desc[:1500], "refs": refs,
                 "pub": d.get("cveMetadata", {}).get("datePublished", "")[:10], "ssvc": ssvc}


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


def parse_feed(raw):
    root = ET.fromstring(raw)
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
            items = parse_feed(get(fd["url"], timeout=30))
            kw = fd.get("keywords")
            n = 0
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
                if it["url"] not in by_url:
                    n += 1
                by_url[it["url"]] = {**by_url.get(it["url"], {}), **rec}
            status.append({"feed": fd["name"], "ok": True, "items": len(items), "new": n})
            log(f"[{kind}] {fd['name']}: {len(items)} 則（新增 {n}）")
        except Exception as e:
            status.append({"feed": fd["name"], "ok": False, "error": str(e)[:160]})
            log(f"[{kind}] {fd['name']} 失敗：{e}")
    out = sorted(by_url.values(), key=lambda x: x.get("date", ""), reverse=True)
    cutoff = f"{SINCE_YEAR}-01-01"
    pins = [x for x in out if x.get("pin")]
    rest = [x for x in out if not x.get("pin") and x.get("date", "9") >= cutoff][: NEWS_KEEP if kind == "news" else CTI_KEEP]
    return sorted(pins + rest, key=lambda x: x.get("date", ""), reverse=True)


# ---------------------------------------------------------------- AI 技術報告（選用）
AI_SYSTEM = """你是資深漏洞研究員，為防禦方（SOC、藍隊、弱點管理人員）以繁體中文（台灣用語）撰寫漏洞技術分析報告。
報告須依據提供的官方資料與你確知的公開研究，不確定之處要明說「公開資料未揭露」，不可杜撰函式名稱或版本。
以分析與防禦為目的：可說明漏洞成因、攻擊流程、請求或程式碼的關鍵片段與修補差異，但不得提供可直接執行的完整攻擊程式、Shellcode 或武器化步驟。
輸出 Markdown，章節依序為：
## 概要
## 攻擊手法（含 MITRE ATT&CK 技術編號）
## 漏洞原理
## 利用方式與攻擊鏈
## 程式碼分析（以示意程式碼說明有漏洞的寫法與修補方式）
## 偵測與緩解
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
    a = ap.parse_args()

    meta = load("meta.json", {})
    status = []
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
    enrich(cves, a.reenrich)
    keep = [r for r in cves.values() if (r.get("kev", {}).get("added") or r.get("pub") or "0") >= str(SINCE_YEAR)]
    keep.sort(key=lambda r: (r.get("kev", {}).get("added") or r.get("pub") or ""), reverse=True)
    save("cves.json", keep)

    cfg = json.loads((ROOT / "config" / "feeds.json").read_text("utf-8"))
    if a.skip_feeds:
        cfg = {"news": [], "cti": []}
    save("news.json", fetch_feeds("news", cfg["news"], load("news.json", []), status))
    save("cti.json", fetch_feeds("cti", cfg["cti"], load("cti.json", []), status))

    n_ai = ai_writeups({r["id"]: r for r in keep}, a.ai_limit)
    n_w = compile_writeups()
    now = dt.datetime.now(dt.timezone(dt.timedelta(hours=8)))
    meta.update({"updated": now.strftime("%Y-%m-%d %H:%M"), "tz": "Asia/Taipei", "counts": {
        "cves": len(keep), "news": len(load("news.json", [])), "cti": len(load("cti.json", [])),
        "actors": len(load("actors.json", [])), "writeups": n_w},
        "last_run": {"new_kev": new_kev, "new_nvd": new_nvd, "ai_writeups": n_ai}})
    if status:
        meta["feeds"] = status
    save("meta.json", meta)
    log(json.dumps(meta["counts"], ensure_ascii=False), meta["last_run"])


if __name__ == "__main__":
    main()
