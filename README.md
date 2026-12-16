# 資安情資中心（Cyber Threat Intel Hub）

互動式資安情資網站：瀏覽與搜尋 **CISA KEV 已遭利用漏洞**、CVE 詳細資料、**研究員角度的漏洞技術分析報告**、國內外**資安新聞**、**CTI 威脅情資報告**、**威脅情報儀表板**（ICSDA MISP）與 **MITRE ATT&CK 威脅組織**。支援日間／夜間模式，純靜態網站，可直接部署到 GitHub Pages，並由 GitHub Actions 每日台北時間早上 7:00 自動更新（配合 ICSDA 更新時間）。

## 目錄結構

```
index.html                 網站入口
assets/style.css           樣式（日夜主題）
assets/app.js              前端程式（搜尋、篩選、路由、Markdown 渲染）
assets/cwe.js              CWE 弱點類型知識庫（無專屬報告的漏洞自動分析用）
data/*.json                網站資料（由腳本產生）
content/writeups/*.md      研究員技術分析報告（可自行新增）
content/writeups/auto/     AI 輔助產生的報告（每日自動）
config/feeds.json          新聞與 CTI 的 RSS 來源清單（可增刪）
config/seed_news.json      人工精選新聞（永久保留）
config/seed_cti.json       人工精選 CTI 報告（永久保留）
config/extra_cves.json     未列入 KEV 但需收錄的重大 CVE
scripts/update.py          每日更新腳本（含 ICSDA 日報、台灣事件時間軸與威脅情報儀表板；--only threat 只更新威脅情報）
scripts/build_actors.py    ATT&CK 威脅組織資料
.github/workflows/update.yml  每日排程與 Pages 部署
```

## 部署到 GitHub Pages

1. 在 GitHub 建立新的儲存庫（例如 `cyber-intel`），預設分支名稱為 `main`。
2. 把本資料夾全部內容推上去：
   ```bash
   git init && git add . && git commit -m "初始版本"
   git branch -M main
   git remote add origin https://github.com/<你的帳號>/cyber-intel.git
   git push -u origin main
   ```
3. 儲存庫 **Settings → Pages → Build and deployment → Source** 選擇 **GitHub Actions**。
4. **Settings → Actions → General → Workflow permissions** 選擇 **Read and write permissions**。
5. 到 **Actions** 分頁，選「每日資安情資更新」→ **Run workflow** 手動執行一次。完成後網址為 `https://<你的帳號>.github.io/cyber-intel/`。

之後每天自動執行（威脅情報另於台北時間 07:13 單獨更新）（GitHub 排程在尖峰時段可能延遲數分鐘至一小時）。

### 選用設定（Settings → Secrets and variables → Actions）

| 名稱 | 類型 | 作用 |
|---|---|---|
| `ANTHROPIC_API_KEY` | Secret | 設定後每天為新增的 KEV 漏洞自動撰寫技術分析報告（網站會標示「AI 輔助・未經人工審閱」）。未設定則略過，漏洞頁面改用 CWE 自動分析。 |
| `NVD_API_KEY` | Secret | NVD API 金鑰，提高 NVD 查詢速率上限（免費申請）。 |
| `AI_WRITEUP_LIMIT` | Variable | 每日 AI 報告篇數上限，預設 5。 |
| `WRITEUP_MODEL` | Variable | AI 報告使用的模型，預設 `claude-opus-5-5`。 |

## 本機預覽

```bash
python -m http.server 8000
# 瀏覽 http://localhost:8000
```

（直接雙擊 index.html 會因瀏覽器限制無法讀取 data/*.json。）

## 手動更新資料

```bash
python scripts/build_actors.py      # MITRE ATT&CK 威脅組織
python scripts/update.py            # KEV、CVE.org、NVD、RSS、（選用）AI 報告
```

## 新增研究員報告

在 `content/writeups/` 新增 `CVE-YYYY-NNNNN.md`，開頭加上：

```markdown
---
id: CVE-2024-3400
title: "報告標題"
cves: ["CVE-2024-3400"]
tags: ["指令注入", "防火牆"]
date: 2024-04-12
author: 作者
---

## 概要
...
```

建議章節：概要、攻擊手法（ATT&CK）、漏洞原理、利用方式與攻擊鏈、程式碼分析、偵測與緩解、參考資料。執行 `scripts/update.py` 或等每日排程即會編入網站。

## 資料來源與權威性

- **權威來源**：CISA KEV、CVE.org（CVE List V5）、NVD、MITRE ATT&CK、CISA／TWCERT/CC／NCSC／JPCERT/CC／MSRC 公告、各大資安廠商研究單位（Mandiant、Unit 42、Talos、Microsoft、Check Point、ESET、Kaspersky、Trend Micro）。
- **非權威來源**（網站會標示）：iThome、The Hacker News、BleepingComputer、SecurityWeek 等媒體。
- 抓取失敗的 RSS 來源會顯示在網站「資料來源」頁，可在 `config/feeds.json` 修正網址。

技術分析內容僅供防禦與研究用途，未包含可直接執行的攻擊程式。
