/* 依 CWE 類型產生的「自動技術分析」知識庫。
   當某個 CVE 尚無專屬研究員報告時，網站以此內容搭配官方描述組成分析，並清楚標示為自動產生。 */
window.CWE_KB = {
  "CWE-78": {
    n: "作業系統指令注入", t: ["T1190", "T1059"],
    a: "攻擊者把 shell 中繼字元（; | & ` $( ) 換行）放進會被組成系統命令的參數，使目標以服務帳號權限執行任意命令；邊界設備（VPN、防火牆、NAS、路由器）的 Web 管理介面最常見。",
    p: "程式將外部輸入以字串拼接方式傳給 system()、popen()、subprocess(shell=True)、Runtime.exec(\"sh -c ...\") 等會經過 shell 解譯的 API，輸入中的特殊字元被 shell 解讀為命令分隔或子命令。",
    e: "1. 找到會帶入命令的參數（檔名、主機名、IP、診斷工具的 ping/traceroute 目標）。\n2. 以時間延遲或 DNS 回呼確認注入點（盲注）。\n3. 下載並執行後門、建立反向連線或寫入 WebShell；若服務以 root 執行即取得完整控制。",
    v: "# 有漏洞\nhost = request.args['host']\nos.system('ping -c 1 ' + host)          # host = '1.1.1.1; id'\n\n# 修正：不經 shell，參數以陣列傳遞並驗證格式\nif not re.fullmatch(r'[0-9a-fA-F:.]{2,45}', host): abort(400)\nsubprocess.run(['ping', '-c', '1', host], shell=False, timeout=5)",
    d: "監控 Web 服務程序（httpd、nginx、java、node、python）產生 sh/bash/cmd/powershell 子程序；WAF 比對 ;、|、`、$(、%0a 等字元；限制設備管理介面僅內網可達。"
  },
  "CWE-77": { ref: "CWE-78" },
  "CWE-88": { ref: "CWE-78" },
  "CWE-22": {
    n: "路徑穿越", t: ["T1190", "T1083", "T1005"],
    a: "利用 ../、URL 編碼（%2e%2e%2f）、雙重編碼或 Windows 反斜線，讓檔案讀寫跳出預期目錄，讀取設定檔／金鑰，或寫入 WebShell、cron、授權金鑰等達成程式碼執行。",
    p: "程式以使用者提供的檔名組合路徑後直接開檔，未先正規化（canonicalize）再比對是否位於允許的根目錄下；或在授權判斷與實際存取時對路徑的解碼次數不同。",
    e: "1. 找出下載、上傳、匯入、語系檔、範本等帶檔名的參數。\n2. 讀取 /etc/passwd、web.config、設定檔或 Session 檔確認。\n3. 若可寫入：寫到 Web 根目錄、啟動腳本或排程目錄取得執行權。",
    v: "// 有漏洞\nString f = req.getParameter(\"file\");\nreturn Files.readAllBytes(Paths.get(\"/srv/files/\" + f));   // file=../../etc/passwd\n\n// 修正：正規化後確認仍在根目錄內\nPath base = Paths.get(\"/srv/files\").toRealPath();\nPath p = base.resolve(f).normalize();\nif (!p.startsWith(base)) throw new SecurityException();",
    d: "日誌比對 ../、..%2f、%2e%2e、..\\\\；檔案完整性監控 Web 根目錄；執行帳號採最小權限，Web 目錄設為不可寫。"
  },
  "CWE-23": { ref: "CWE-22" }, "CWE-24": { ref: "CWE-22" }, "CWE-36": { ref: "CWE-22" },
  "CWE-73": { ref: "CWE-22" },
  "CWE-59": {
    n: "符號連結跟隨（Link Following）", t: ["T1068"],
    a: "低權限使用者在高權限程序會寫入或刪除的位置建立符號連結／目錄接合點（junction），讓高權限程序對攻擊者選定的檔案進行操作，常用於 Windows 服務與安裝程式的本機權限提升。",
    p: "特權程序在可被一般使用者控制的目錄（Temp、ProgramData）操作檔案，未使用安全開檔旗標或未檢查最終路徑，攻擊者以 junction + 物件管理員符號連結改寫目標。",
    e: "1. 以 Procmon 觀察特權程序對可寫目錄的檔案操作。\n2. 在操作前把目錄換成指向 C:\\\\Windows\\\\System32 等位置的 junction。\n3. 使特權程序覆寫或刪除系統檔，再串接 DLL 載入等手法取得 SYSTEM。",
    v: "// 修正方向（Windows）：開檔時避免跟隨重新解析點\nHANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_NEW,\n    FILE_FLAG_OPEN_REPARSE_POINT, NULL);\n// 並在操作前以 GetFinalPathNameByHandle 確認實際路徑",
    d: "監控一般使用者建立指向系統目錄的 junction；Sysmon 事件 11/23；修補應用程式並移除特權程序對共享可寫目錄的依賴。"
  },
  "CWE-79": {
    n: "跨站腳本（XSS）", t: ["T1189", "T1539"],
    a: "把 JavaScript 注入頁面，在受害者瀏覽器以該網站身分執行，竊取 Session、發送 CSRF 請求或在管理後台建立帳號；結合 Webmail、協作平台時可做到零點擊。",
    p: "輸出時未依語境（HTML 本文、屬性、JavaScript、URL）進行編碼，或以 innerHTML、v-html、dangerouslySetInnerHTML 插入不受信任資料。",
    e: "1. 找出反射或儲存的輸入點。\n2. 以 <svg onload> 等向量繞過過濾。\n3. 誘使管理員瀏覽 → 以其 Session 呼叫管理 API。",
    v: "// 有漏洞\nel.innerHTML = '<b>' + comment + '</b>';\n// 修正：使用 textContent 或範本引擎的自動跳脫\nconst b = document.createElement('b'); b.textContent = comment; el.append(b);\n// 並設定 CSP：script-src 'self'; object-src 'none'",
    d: "CSP 違規回報、WAF 規則；Session Cookie 設 HttpOnly + SameSite；郵件／協作平台套用原廠修補。"
  },
  "CWE-89": {
    n: "SQL 注入", t: ["T1190", "T1005"],
    a: "在查詢參數中加入 SQL 語法改變查詢語意，可讀取或修改資料庫、繞過登入，在部分資料庫（MSSQL xp_cmdshell、PostgreSQL COPY FROM PROGRAM）可進一步執行系統命令。",
    p: "以字串拼接或格式化組成 SQL 查詢，輸入未經參數化。ORM 的 raw query、ORDER BY 欄位名稱等無法參數化之處最常見。",
    e: "1. 以單引號、布林與時間型盲注確認。\n2. 列舉資料表、取得管理員雜湊或 Session。\n3. 利用資料庫功能寫檔或執行命令，或建立管理員以使用後台上傳功能。",
    v: "-- 有漏洞（C#）\nvar sql = \"SELECT * FROM users WHERE name='\" + name + \"'\";\n-- 修正：參數化查詢\nvar cmd = new SqlCommand(\"SELECT * FROM users WHERE name=@n\", conn);\ncmd.Parameters.AddWithValue(\"@n\", name);",
    d: "資料庫稽核大量錯誤或異常 UNION/SLEEP 查詢；WAF；資料庫帳號最小權限並停用 xp_cmdshell。"
  },
  "CWE-94": {
    n: "程式碼注入／運算式注入", t: ["T1190", "T1059"],
    a: "把程式碼或運算式語言（OGNL、SpEL、EL、JNDI、模板語法、eval）放進會被求值的輸入，直接在伺服器上執行任意程式碼。",
    p: "應用程式或框架將外部輸入交給直譯器求值：eval()、模板引擎渲染使用者字串、日誌／設定中的查找語法、運算式語言處理 URL 或參數。",
    e: "1. 以數學運算（${7*7}、#{7*7}）確認求值。\n2. 取得 Runtime、Process 或 child_process 等物件。\n3. 執行系統命令並部署 WebShell 或記憶體後門。",
    v: "// 有漏洞（Java EL / SpEL）\nExpression exp = parser.parseExpression(userInput);   // T(java.lang.Runtime).getRuntime().exec(...)\nexp.getValue();\n// 修正：不要求值使用者輸入；必要時使用 SimpleEvaluationContext 並限制型別存取",
    d: "監控應用程序產生 shell 子程序；WAF 比對 ${、#{、%{、T(；升級框架並關閉不需要的運算式功能。"
  },
  "CWE-95": { ref: "CWE-94" }, "CWE-917": { ref: "CWE-94" }, "CWE-1336": { ref: "CWE-94" }, "CWE-74": { ref: "CWE-94" },
  "CWE-502": {
    n: "不受信任資料的反序列化", t: ["T1190", "T1059"],
    a: "送出特製的序列化物件（Java ObjectInputStream、.NET BinaryFormatter／ViewState、PHP unserialize、Python pickle、YAML），利用類別庫中既有的「gadget chain」在反序列化過程中觸發任意程式碼執行。",
    p: "程式對外部可控的位元組直接反序列化成任意型別物件；反序列化時會呼叫物件的特殊方法（readObject、__wakeup、__reduce__、setter），串起來即可呼叫危險函式。",
    e: "1. 識別序列化格式（Java 為 AC ED 00 05 / rO0AB，.NET 為 AAEAAAD/////）。\n2. 依目標 classpath 選擇 gadget chain（如 CommonsCollections、TypeConfuseDelegate）。\n3. 觸發後取得程式碼執行；若為 .NET ViewState，需取得 MachineKey 才能簽章。",
    v: "// 有漏洞（Java）\nObject o = new ObjectInputStream(req.getInputStream()).readObject();\n// 修正：改用 JSON 等資料格式並綁定固定型別；必須反序列化時使用允許清單\nObjectInputFilter f = ObjectInputFilter.Config.createFilter(\"com.example.dto.*;!*\");\nois.setObjectInputFilter(f);",
    d: "偵測請求中序列化魔術位元組；啟用 JEP 290 過濾器；.NET 停用 BinaryFormatter 並輪替 MachineKey。"
  },
  "CWE-287": {
    n: "驗證不當", t: ["T1190", "T1078"],
    a: "利用驗證流程缺陷（可偽造的標頭、權杖驗證錯誤、狀態機漏洞、路徑比對不一致）在未提供有效憑證的情況下以合法使用者或管理員身分存取。",
    p: "驗證決策依賴客戶端可控資料（Header、Cookie、Referer、來源 IP），或權杖簽章／到期未驗證，或部分端點遺漏驗證檢查。",
    e: "1. 比對修補前後差異或測試替代路徑（大小寫、尾斜線、編碼、HTTP 方法）。\n2. 存取管理 API 建立帳號、上傳設定或外掛。\n3. 串接其他已驗證漏洞（指令注入）取得 RCE。",
    v: "// 有漏洞：以可偽造的標頭判斷內部請求\nif (req.headers['x-forwarded-for'] === '127.0.0.1') return next();\n// 修正：內部元件以 mTLS 或簽章權杖證明身分；預設拒絕\nif (!verifyJwt(req.headers.authorization, PUBKEY)) return res.sendStatus(401);",
    d: "稽核異常的管理員建立與設定變更；限制管理介面來源；比對無對應登入事件的高權限操作。"
  },
  "CWE-288": { ref: "CWE-287" }, "CWE-290": { ref: "CWE-287" }, "CWE-294": { ref: "CWE-287" }, "CWE-303": { ref: "CWE-287" }, "CWE-305": { ref: "CWE-287" }, "CWE-1390": { ref: "CWE-287" },
  "CWE-306": {
    n: "關鍵功能缺少驗證", t: ["T1190"],
    a: "直接呼叫原本應該需要登入的功能（設定、帳號管理、檔案上傳、命令執行 API），常見於嵌入式設備、管理介面與協定實作的狀態機。",
    p: "開發者假設功能只會在登入後被呼叫，或依賴前端隱藏入口；後端未對每個請求進行驗證，或協定實作在驗證完成前就處理後續訊息。",
    e: "1. 從韌體或 JavaScript 中列舉後端端點。\n2. 不帶 Session 直接呼叫。\n3. 修改設定、建立帳號或觸發命令執行功能。",
    v: "# 修正：在路由層集中套用驗證，預設拒絕\n@app.before_request\ndef require_login():\n    if request.endpoint not in PUBLIC_ENDPOINTS and not current_user.is_authenticated:\n        abort(401)",
    d: "對外掃描暴露的管理端點；日誌中無 Session 卻成功的管理操作；網段隔離管理介面。"
  },
  "CWE-284": {
    n: "存取控制不當", t: ["T1190", "T1068"],
    a: "利用權限檢查缺失或錯誤存取其他使用者資料或管理功能，或在本機以一般使用者身分操作特權資源。",
    p: "授權邏輯不完整：只在前端檢查、只檢查是否登入而未檢查角色、物件層級未驗證擁有者，或系統物件 ACL 設定過寬。",
    e: "1. 以低權限帳號重放高權限請求。\n2. 修改物件 ID、角色欄位或隱藏參數。\n3. 取得管理權限或讀取敏感資料。",
    v: "// 修正：每個請求在伺服器端檢查角色與物件擁有者\nif (!user.roles.includes('admin')) return res.sendStatus(403);\nconst doc = await Doc.findOne({ id, owner: user.id });",
    d: "以角色矩陣做自動化授權測試；稽核 403/200 比例異常；最小權限原則。"
  },
  "CWE-264": { ref: "CWE-284" }, "CWE-285": { ref: "CWE-284" }, "CWE-732": { ref: "CWE-284" }, "CWE-276": { ref: "CWE-284" }, "CWE-668": { ref: "CWE-284" },
  "CWE-862": {
    n: "缺少授權檢查", t: ["T1190", "T1078"],
    a: "已登入（甚至未登入）的使用者可直接呼叫應限管理員的功能，或存取不屬於自己的物件（IDOR）。",
    p: "後端處理函式沒有呼叫授權檢查；常見於新增的 API、AJAX 端點、WordPress 外掛的 admin-ajax 動作。",
    e: "1. 列舉 API 與動作名稱。\n2. 以低權限 Session 呼叫。\n3. 修改設定、上傳檔案或建立管理員。",
    v: "// WordPress 外掛範例：修正為檢查能力與 nonce\nadd_action('wp_ajax_save_settings', function() {\n  check_ajax_referer('save_settings');\n  if (!current_user_can('manage_options')) wp_die('', 403);\n  ...\n});",
    d: "以自動化測試覆蓋每個端點的授權；稽核低權限帳號呼叫管理 API。"
  },
  "CWE-863": { ref: "CWE-862" }, "CWE-639": { ref: "CWE-862" }, "CWE-425": { ref: "CWE-862" },
  "CWE-269": {
    n: "權限管理不當（權限提升）", t: ["T1068", "T1548"],
    a: "利用系統元件、驅動程式或服務的權限處理錯誤，從一般使用者提升至 SYSTEM／root，常與遠端漏洞串連成完整攻擊鏈。",
    p: "特權程序代替低權限使用者執行操作時未正確模擬（impersonate）或檢查權限，或權限降級失敗。",
    e: "1. 取得低權限執行環境（釣魚、瀏覽器漏洞）。\n2. 呼叫有缺陷的系統介面（ALPC、IOCTL、RPC、setuid 程式）。\n3. 取得 SYSTEM/root 後停用防護、傾印憑證。",
    v: "// 修正方向：特權服務代替用戶端操作前先模擬用戶端身分\nRpcImpersonateClient(hBinding);\nHANDLE h = CreateFileW(userPath, ...);   // 以用戶端權限存取\nRpcRevertToSelf();",
    d: "EDR 偵測異常權杖、由低完整性程序產生 SYSTEM 子程序；儘速套用作業系統累積更新。"
  },
  "CWE-250": { ref: "CWE-269" }, "CWE-266": { ref: "CWE-269" }, "CWE-274": { ref: "CWE-269" },
  "CWE-787": {
    n: "越界寫入（記憶體破壞）", t: ["T1203", "T1068", "T1190"],
    a: "以特製輸入（文件、網頁、封包、字型、影像）觸發緩衝區越界寫入，覆寫相鄰資料或控制結構，進而控制程式流程；常見於瀏覽器、作業系統核心、VPN／防火牆服務。",
    p: "長度計算錯誤、整數溢位、邊界檢查缺失或 off-by-one，使寫入超出配置的緩衝區範圍（堆疊或堆積）。",
    e: "1. 以 fuzzing 或修補比對找到觸發條件。\n2. 堆積整形（heap grooming）使可控物件緊鄰受害緩衝區。\n3. 覆寫函式指標／vtable／長度欄位，繞過 ASLR／DEP／CFG 後執行 ROP 鏈；瀏覽器漏洞通常再串接沙箱逃逸。",
    v: "/* 有漏洞 */\nchar buf[256];\nmemcpy(buf, pkt->data, pkt->len);          /* len 由封包決定 */\n/* 修正 */\nif (pkt->len > sizeof(buf)) return -EINVAL;\nmemcpy(buf, pkt->data, pkt->len);",
    d: "啟用編譯器與系統緩解（ASLR、CFG、Stack Canary、MTE）；監控服務異常崩潰（可能為利用嘗試）；儘速更新瀏覽器與邊界設備。"
  },
  "CWE-119": { ref: "CWE-787" }, "CWE-120": { ref: "CWE-787" }, "CWE-121": { ref: "CWE-787" }, "CWE-122": { ref: "CWE-787" }, "CWE-124": { ref: "CWE-787" }, "CWE-680": { ref: "CWE-787" },
  "CWE-125": {
    n: "越界讀取（資訊洩漏）", t: ["T1190", "T1552"],
    a: "讀取超出緩衝區的記憶體，洩漏 Session Token、金鑰或位址資訊；位址洩漏常被用來繞過 ASLR，作為記憶體破壞利用鏈的第一步。",
    p: "讀取長度由外部輸入或錯誤計算決定（例如 snprintf 回傳值被當成實際長度、TLV 長度未驗證）。",
    e: "1. 送出觸發超長讀取的請求。\n2. 從回應中擷取記憶體片段（Token、Cookie、指標）。\n3. 重放 Session 或計算模組基底位址供後續利用。",
    v: "/* 有漏洞：snprintf 回傳「應寫入長度」，可能大於緩衝區 */\nint n = snprintf(buf, sizeof buf, fmt, host);\nsend(fd, buf, n, 0);\n/* 修正 */\nif (n < 0 || (size_t)n >= sizeof buf) return -1;",
    d: "修補後強制終止所有既有 Session 並輪替金鑰；監控 Session 來源 IP 突變。"
  },
  "CWE-416": {
    n: "釋放後使用（Use-After-Free）", t: ["T1203", "T1068", "T1189"],
    a: "使程式在物件被釋放後仍透過懸置指標使用它；攻擊者在釋放後立即以可控資料重新佔用該記憶體，就能控制虛擬函式表或欄位，達成程式碼執行。瀏覽器 JavaScript 引擎、Windows Win32k 與 Linux 核心最常見。",
    p: "物件生命週期管理錯誤：參照計數不正確、回呼（callback）中釋放物件後呼叫端仍繼續使用、競爭條件下兩條路徑同時釋放與使用。",
    e: "1. 觸發釋放（例如在 JS 回呼中移除 DOM 節點）。\n2. 以大量相同大小的配置（heap spray）重新佔用。\n3. 透過懸置指標呼叫偽造的 vtable 取得任意讀寫，再提升為程式碼執行。",
    v: "/* 有漏洞 */\nfree(obj);\nif (err) obj->cb(obj);       /* 懸置指標 */\n/* 修正：釋放後立即清空，並以參照計數管理生命週期 */\nfree(obj); obj = NULL;",
    d: "瀏覽器與作業系統自動更新；啟用 MiraclePtr／PartitionAlloc 等強化配置器；EDR 偵測瀏覽器產生異常子程序。"
  },
  "CWE-843": {
    n: "型別混淆", t: ["T1189", "T1203"],
    a: "使程式以錯誤的型別解讀物件記憶體，常見於 JavaScript 引擎 JIT 最佳化錯誤（如 V8），可得到任意位址讀寫並執行 shellcode，是瀏覽器零時差的主要類型。",
    p: "JIT 編譯器對物件形狀（Map/Shape）的假設在執行期被打破但未去最佳化，或 C++ 程式以 static_cast 轉成錯誤子類別。",
    e: "1. 以 JavaScript 觸發 JIT 錯誤假設，造成 double/object 陣列混淆。\n2. 建立 addrof/fakeobj 原語取得任意讀寫。\n3. 覆寫 WebAssembly RWX 頁面或 JIT 程式碼執行，再串接沙箱逃逸。",
    v: "// C++ 示意：未檢查實際型別就轉型\nNode* n = getNode();\nElement* e = static_cast<Element*>(n);   // n 可能是 Text\n// 修正：使用 dynamic_cast 或型別標籤檢查\nif (n->type() != Node::ELEMENT) return;",
    d: "瀏覽器自動更新與強制重新啟動；企業可停用 JIT（Edge 強化安全性模式）降低攻擊面。"
  },
  "CWE-190": {
    n: "整數溢位／環繞", t: ["T1203", "T1068"],
    a: "利用長度或數量計算時的整數溢位，使配置的緩衝區比實際寫入量小，進而造成越界寫入。",
    p: "乘法或加法結果超出型別範圍（如 count * size），或有號／無號轉換錯誤，導致邊界檢查失效。",
    e: "1. 提供極大的數量欄位使配置大小環繞成小值。\n2. 後續複製時依原始數量寫入，造成堆積溢位。\n3. 依 CWE-787 的方式取得程式碼執行。",
    v: "/* 有漏洞 */\nbuf = malloc(n * sizeof(item));   /* n*16 溢位 */\n/* 修正 */\nif (n > SIZE_MAX / sizeof(item)) return -1;\nbuf = calloc(n, sizeof(item));",
    d: "使用安全算術函式（__builtin_mul_overflow）；fuzzing；更新受影響元件。"
  },
  "CWE-362": {
    n: "競爭條件", t: ["T1068"],
    a: "在兩個執行緒／程序存取共享資源的時間窗口中插入操作（TOCTOU），使檢查與使用之間的狀態被改變，常導致 UAF 或權限提升。",
    p: "缺乏適當鎖定或原子操作；檢查（check）與使用（use）分屬兩個步驟；訊號處理器呼叫非 async-signal-safe 函式。",
    e: "1. 以大量並行嘗試擴大時間窗口（userfaultfd、FUSE、CPU 綁定）。\n2. 在窗口內替換檔案、釋放物件或改變狀態。\n3. 取得記憶體破壞或越權存取。",
    v: "/* TOCTOU 有漏洞 */\nif (access(path, W_OK) == 0) fd = open(path, O_WRONLY);\n/* 修正：直接以實際權限開檔並以 fd 操作 */\nfd = open(path, O_WRONLY | O_NOFOLLOW);",
    d: "核心與系統套件更新；監控異常大量重試與崩潰。"
  },
  "CWE-367": { ref: "CWE-362" }, "CWE-364": { ref: "CWE-362" },
  "CWE-918": {
    n: "伺服器端請求偽造（SSRF）", t: ["T1190", "T1552.005"],
    a: "讓伺服器代替攻擊者向內部系統或雲端中繼資料服務（169.254.169.254）發出請求，取得雲端憑證、存取內部管理介面，或作為驗證繞過的跳板。",
    p: "伺服器依使用者提供的 URL、主機名或 Cookie 決定請求目標，未限制協定、主機與重新導向。",
    e: "1. 找出 Webhook、URL 預覽、匯入、代理路由參數。\n2. 指向內部 IP、localhost 管理埠或中繼資料服務。\n3. 取得 IAM 憑證或以伺服器身分呼叫內部 API。",
    v: "# 修正：解析並驗證目標 IP，不跟隨重新導向\nip = ipaddress.ip_address(socket.gethostbyname(urlparse(u).hostname))\nif ip.is_private or ip.is_loopback or ip.is_link_local: abort(400)\nrequests.get(u, allow_redirects=False, timeout=5)",
    d: "雲端啟用 IMDSv2；出站流量允許清單；監控伺服器對內部網段的異常請求。"
  },
  "CWE-434": {
    n: "不受限制的檔案上傳", t: ["T1190", "T1505.003"],
    a: "上傳可執行的腳本（.php、.jsp、.aspx）或可被解析的檔案到 Web 可存取目錄，直接取得 WebShell。",
    p: "只檢查 Content-Type 或副檔名黑名單，未限制儲存位置與執行權限；或解壓縮時未檢查路徑（Zip Slip）。",
    e: "1. 以雙副檔名、大小寫、null byte、.htaccess 繞過檢查。\n2. 找出檔案儲存路徑。\n3. 造訪上傳的腳本執行命令。",
    v: "# 修正：白名單副檔名、重新命名、存放於非 Web 目錄並禁止執行\next = os.path.splitext(f.filename)[1].lower()\nif ext not in {'.png', '.jpg', '.pdf'}: abort(400)\npath = os.path.join(UPLOAD_DIR_OUTSIDE_WEBROOT, uuid4().hex + ext)",
    d: "監控上傳目錄新建腳本檔；Web 伺服器設定上傳目錄不可執行。"
  },
  "CWE-20": {
    n: "輸入驗證不當", t: ["T1190"],
    a: "此 CWE 範圍較廣，實際攻擊方式取決於未驗證的輸入流向何處（命令、路徑、記憶體長度、驗證邏輯）。請參考官方描述與參考連結判斷具體類型。",
    p: "程式未驗證外部輸入的格式、長度、範圍或型別，就將其用於安全相關的操作。",
    e: "1. 判斷輸入最終流向（sink）。\n2. 依該 sink 的類型構造輸入（見對應的 CWE：78、22、787、287 等）。\n3. 取得程式碼執行、資訊洩漏或權限提升。",
    v: "// 原則：在信任邊界以允許清單驗證格式、長度與範圍\nconst schema = z.object({ id: z.string().regex(/^[a-z0-9-]{1,36}$/), qty: z.number().int().min(1).max(100) });\nconst input = schema.parse(req.body);",
    d: "依原廠公告套用修補；以官方緩解措施降低暴露面。"
  },
  "CWE-200": {
    n: "敏感資訊洩漏", t: ["T1552", "T1005"],
    a: "取得不應公開的資訊（憑證、設定、記憶體內容、使用者資料），常作為後續入侵的跳板。",
    p: "錯誤訊息、除錯端點、備份檔、未授權 API 或記憶體讀取缺陷暴露敏感資料。",
    e: "1. 存取洩漏端點或觸發錯誤。\n2. 取得帳密、金鑰或 Session。\n3. 以取得的憑證登入。",
    v: "// 修正：生產環境關閉詳細錯誤，回傳一般訊息並記錄於伺服器端\napp.use((err, req, res, next) => { log.error(err); res.status(500).json({ error: 'internal' }); });",
    d: "輪替可能外洩的憑證；監控異常的資料存取量。"
  },
  "CWE-798": {
    n: "寫死的憑證", t: ["T1078.001"],
    a: "使用韌體或程式中內建的預設帳密或金鑰登入，常見於 IoT、攝影機、NAS 與工控設備，也被 Mirai 類殭屍網路大規模利用。",
    p: "開發者在程式碼或韌體中嵌入固定帳號密碼、API 金鑰或私鑰，所有設備共用且使用者無法變更。",
    e: "1. 從韌體或公開資料取得憑證。\n2. 對網際網路上的設備大規模登入。\n3. 植入殭屍程式或作為跳板。",
    v: "// 修正：首次啟動強制設定密碼；機密由安全儲存或環境變數提供\nconst key = process.env.API_KEY; if (!key) throw new Error('API_KEY missing');",
    d: "掃描暴露設備並變更預設密碼；不將管理介面暴露於網際網路。"
  },
  "CWE-521": { ref: "CWE-798" }, "CWE-1188": { ref: "CWE-798" },
  "CWE-352": {
    n: "跨站請求偽造（CSRF）", t: ["T1189"],
    a: "誘使已登入的使用者瀏覽惡意頁面，讓瀏覽器自動帶著 Cookie 對目標網站送出變更狀態的請求（改設定、新增帳號）。",
    p: "狀態變更請求未驗證 CSRF Token、Origin 或 SameSite Cookie。",
    e: "1. 構造自動送出的表單或圖片請求。\n2. 誘使管理員造訪。\n3. 以其身分修改設定。",
    v: "// 修正：Cookie SameSite=Lax/Strict，並驗證 CSRF Token 或 Origin\nif (req.get('origin') !== 'https://app.example.com') return res.sendStatus(403);",
    d: "檢查 Referer/Origin 異常；管理介面設定 SameSite。"
  },
  "CWE-611": {
    n: "XML 外部實體（XXE）", t: ["T1190", "T1005"],
    a: "在 XML 中宣告外部實體讀取本機檔案、發出 SSRF 請求或造成 DoS（Billion Laughs）。",
    p: "XML 解析器預設啟用 DTD 與外部實體解析。",
    e: "1. 送出含 <!ENTITY x SYSTEM \"file:///etc/passwd\"> 的 XML。\n2. 透過回應或 OOB 通道取回內容。\n3. 讀取設定與金鑰。",
    v: "// 修正（Java）：停用 DTD\nDocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\nf.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);",
    d: "WAF 比對 <!DOCTYPE/<!ENTITY；更新解析器並停用 DTD。"
  },
  "CWE-400": {
    n: "資源耗盡（阻斷服務）", t: ["T1499"],
    a: "以少量請求耗盡 CPU、記憶體、連線或執行緒，使服務無法回應（例如 HTTP/2 Rapid Reset）。",
    p: "缺乏速率限制、資源配額或演算法複雜度保護。",
    e: "1. 找到放大比高的請求。\n2. 大量並行送出。\n3. 造成服務中斷。",
    v: "# 修正：速率限制與資源上限\nlimit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;\nhttp2_max_concurrent_streams 100;",
    d: "CDN／DDoS 防護；監控流量與錯誤率。"
  },
  "CWE-506": {
    n: "嵌入惡意程式碼（後門）", t: ["T1195.002"],
    a: "軟體或更新包被植入後門，安裝即遭控制，屬供應鏈攻擊。",
    p: "建置環境、套件帳號或發行流程遭入侵，或維護者本身具惡意。",
    e: "1. 入侵供應鏈取得發行權限。\n2. 發布帶後門版本。\n3. 下游使用者更新後被控制。",
    v: "# 防禦：鎖定版本與雜湊、驗證簽章、比對發行包與原始碼\npip install --require-hashes -r requirements.txt",
    d: "SBOM 盤點；監控套件異常網路連線；採用可重現建置。"
  },
  "CWE-347": {
    n: "密碼學簽章驗證不當", t: ["T1553", "T1606"],
    a: "利用簽章驗證缺陷偽造權杖、更新包或憑證，冒充合法身分或推送惡意更新。",
    p: "未驗證簽章、接受 alg=none、使用錯誤金鑰或未檢查簽發者／用途。",
    e: "1. 構造未簽章或以自有金鑰簽章的權杖／更新。\n2. 目標接受為合法。\n3. 取得存取權或程式碼執行。",
    v: "// 修正：固定演算法與金鑰並驗證 iss/aud/exp\njwt.verify(token, PUBKEY, { algorithms: ['RS256'], issuer: ISS, audience: AUD });",
    d: "輪替金鑰；稽核異常權杖簽發者。"
  },
  "CWE-693": {
    n: "保護機制失效", t: ["T1211", "T1553.005"],
    a: "繞過作業系統或應用程式的安全功能（如 SmartScreen、Mark-of-the-Web、Office 受保護的檢視），讓惡意檔案在無警告下執行，常見於釣魚攻擊鏈。",
    p: "安全功能在特定檔案格式、壓縮檔或簽章情境下未正確套用。",
    e: "1. 以特製的捷徑、ISO/VHD、壓縮檔或簽章檔案傳遞。\n2. 使用者開啟時未觸發警告。\n3. 執行惡意程式。",
    v: "// 防禦：封鎖高風險附件類型、啟用 ASR 規則並套用修補",
    d: "郵件閘道封鎖 .lnk/.iso/.vhd/.url；EDR 偵測 explorer.exe 開啟網路下載檔案後產生 script host。"
  }
};
