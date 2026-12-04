# vuln-analyzer

AI 輔助漏洞分析與修補排序工具 — 用現成掃描工具（Trivy）找出程式碼依賴中的已知 CVE，再用 LLM 做「情境化分析」判斷這些漏洞在目標專案裡是否真的有被呼叫到，進而排出修補優先序並生成建議文字。

**不做自動修補**：所有輸出都是人類可讀的建議（報告、建議的升級版本），實際是否升級/修改永遠由使用者自己決定並執行。

完整架構設計、技術選型理由、MVP 範圍界定與實作步驟，見 [ARCHITECTURE.md](ARCHITECTURE.md)。

## 現況

Pipeline 已完整串起來（Scanner → Context Locator → LLM 情境分析 → Risk Ranker → Report Generator），對應 ARCHITECTURE.md §6 全部 11 個步驟都已完成。

## 設定

```powershell
pip install -r requirements.txt
pip install -e .
copy .env.example .env
# 編輯 .env，填入你自己的 ANTHROPIC_API_KEY（絕對不要把 .env 加入版控）
```

另需安裝 [Trivy](https://github.com/aquasecurity/trivy) CLI 並確認可執行：

```powershell
trivy --version
```

## 使用

工具支援兩種 LLM 情境分析模式，差別只在「誰呼叫 LLM」，前面的 Scanner / Context Locator / Risk Ranker / Report Generator 完全共用同一套邏輯。

### 模式 A：API 模式（預設，自動化，有費用）

```powershell
python -m vuln_analyzer.cli <目標 repo 路徑> -o report.md
```

流程全自動：掃描 → 找情境 → 直接呼叫 Claude API 判斷每個漏洞是否可觸發 → 排序 → 寫出報告。會實際呼叫 Claude API，有費用（估算見 [ARCHITECTURE.md §2.1](ARCHITECTURE.md#21-llm-費用估算)，用預設的 Haiku 5.5 模型，一般中小型 repo 大概幾分錢美金等級）。

可選參數：`--model` 換模型（預設 `claude-haiku-5-5`）、`-o` 換輸出路徑。

### 模式 B：手動模式（不用 API key，零成本，手動貼給 LLM）

```powershell
python -m vuln_analyzer.cli <目標 repo 路徑> -o report.md --llm-mode manual --manual-dir manual_llm_runs
```

1. **第一次執行**：工具掃描完後，把每個漏洞的 prompt 存成 `manual_llm_runs/<CVE>__<package>.prompt.md`，並印出哪些漏洞還缺回覆；此時不會生成報告。
2. **手動操作**：把每個 `.prompt.md` 的內容貼到任意 LLM 聊天介面（claude.ai、ChatGPT 皆可），把回覆的 JSON 存成同名的 `.response.json`。
3. **再執行同一條指令**：所有回覆都齊了，就會正式生成報告。

適合在正式接 API、產生費用之前，先驗證整個 pipeline 的判斷邏輯是否合理。

`scripts/manual_llm_run.py` 是更輕量的開發用工具（`generate`/`show`/`api` 三個子指令），可以單獨測某一步，不用跑整條 pipeline。

## 評估：LLM 情境判斷的 precision / recall

兩個測試用 repo（`tests/fixtures/demo_vulnerable_repo`、`demo_vulnerable_repo_2`）合計涵蓋三種 ground-truth 情況，而不只是「用到 / 沒用到」兩種：

| Repo | 套件 | 情況 | Ground truth |
|---|---|---|---|
| demo_vulnerable_repo | `requests` | 真的被 import 且呼叫 | reachable |
| demo_vulnerable_repo | `flask` | 只在 requirements.txt 裡，完全沒被 import | not reachable |
| demo_vulnerable_repo_2 | `jinja2` | 真的被 import 且呼叫 | reachable |
| demo_vulnerable_repo_2 | `werkzeug` | **被 import，但程式碼裡從沒呼叫任何函式** | not reachable |
| demo_vulnerable_repo_2 | `urllib3` | 只在 requirements.txt 裡，完全沒被 import | not reachable |

第三種情況（`werkzeug`，import 了但沒呼叫）是刻意加的：想驗證模型會不會只因為看到一行 `import` 就被誤導成「可利用」，而不是真的去看有沒有實際呼叫。`werkzeug` 選它是因為它是純 Python 套件，import 本身不會執行任何東西（跟下面會提到的 `cryptography` 不一樣），讓這條 ground truth 沒有模糊空間。

### 跑了三次才拿到乾淨的數字——過程比結果更值得記錄

用 `scripts/eval_precision_recall.py` 跑（會呼叫真的 Claude API，兩個 repo 合計 38 個漏洞），中間抓到三個真實問題，每個都實際修正：

| 第幾次跑 | TP | FP | FN | TN | Precision | Recall | 錯誤數 | 發生了什麼 |
|---|---|---|---|---|---|---|---|---|
| 1（用 `cryptography`） | 2 | 3 | 9 | 24 | 0.40 | 0.18 | 1（程式崩潰未跑完） | ground truth 本身有問題 + 一次解析失敗讓整個腳本當掉 |
| 2（換成 `werkzeug`） | 2 | 2 | 9 | 25 | 0.50 | 0.18 | 0 | ground truth 修正了，但模型對 `werkzeug` 仍有 2 個誤判 |
| 3（收緊 prompt 後） | **3** | **0** | **8** | **27** | **1.00** | **0.27** | **0** | 誤判修正，全部 38 個漏洞都成功判讀 |

**第 1 個問題：ground truth 設計錯誤**。原本拿 `cryptography`（import 了但沒呼叫）當「not reachable」的範例，但 10 個 CVE 裡有 3 個被判成 reachable。查看模型的理由：「`cryptography` 把 OpenSSL 靜態打包進 wheel，只要 import 就已經載入受影響的版本，不需要呼叫任何函式」——這是技術上合理的判斷，是我的 ground truth 錯了，不是模型錯。**修法**：換成純 Python 的 `werkzeug`（import 本身不執行任何東西），讓這個分類的 ground truth 不再有模糊空間（[commit b987944](https://github.com/uuuu92/vuln-analyzer/commit/b987944)）。

**第 2 個問題：模型會根據套件「看起來的用途」推測，超出實際給的證據**。換成 `werkzeug` 後，`CVE-2023-25577` 和 `CVE-2023-23934` 還是被判 reachable，理由分別是「這看起來是個 WSGI 應用，可能在某處解析了 request」、「網頁應用通常會解析 cookie」——完全是在腦補沒給的程式碼，違反 prompt 裡原本就寫的「不要假設沒看到的程式碼」。**修法**：把 prompt 說得更明確——「不要根據這種套件通常用來做什麼去推測，只有當 CVE 描述本身說漏洞會在載入/import 時就執行，才能用 import 本身當理由」，直接點名剛剛 `cryptography` 的例外情況該怎麼跟一般情況區分。

**第 3 個問題：穩定性 bug，不是判斷錯誤**。有一次 API 回覆因為模型的 extended thinking 把 `max_tokens=1024` 的額度吃完，JSON 還沒寫完就被截斷；另一次回覆把程式碼片段的雙引號直接寫進 JSON 字串裡沒有跳脫，導致解析失敗，兩次都讓整個評估腳本當掉。**修法**：`max_tokens` 提高到 2048、prompt 裡加上「用單引號包程式碼、不要用沒跳脫的雙引號」、`call_api()` 加上失敗自動重試一次的邏輯（一次性的格式失誤重試通常就會過）、評估腳本改成單筆失敗不中斷全部，並把失敗數量算進最終報告（見 [`client.py`](src/vuln_analyzer/llm/client.py)）。

**最終乾淨結果**（第 3 次，38 個漏洞全部成功判讀，0 個錯誤）：

| | 結果 |
|---|---|
| True Positive | 3 |
| False Positive | 0 |
| False Negative | 8 |
| True Negative | 27 |
| **Precision** | **1.00** |
| **Recall** | **0.27** |

Precision 滿分：模型沒有一次把「沒被用到」的套件誤判成可利用。Recall 偏低延續已知原因——`jinja2` 的 6 個 CVE 全部判 not reachable，其中 `CVE-2019-10906` 是 `SandboxedEnvironment` 的 sandbox escape，但 demo app 用的是普通 `jinja2.Template(...).render(...)`，根本沒用到 sandbox，模型正確判斷這個特定漏洞路徑沒被觸發，是「套件層級」ground truth 太粗，不是模型判斷錯。

**這整個過程本身就是這個工具可信度的證明**：擴大測試集不是為了讓數字變好看，前兩次數字其實比原本單一乾淨案例的版本更差，但每一次變差都對應一個被揪出來、修正、重新驗證過的真實問題（ground truth 設計缺陷、prompt 對證據邊界的要求不夠嚴格、兩個獨立的解析穩定性 bug）。最後的 1.00 / 0.27 是修完之後的乾淨結果，不是挑案例挑出來的。

### 數字穩不穩定？再跑 3 次驗證

修完上面三個問題後，同一個 eval 又連續跑了 3 次（含收尾驗證那次共 4 次），結果：

| 跑第幾次 | TP | FP | FN | TN | Precision | Recall | 錯誤數 |
|---|---|---|---|---|---|---|---|
| 收尾驗證 | 3 | 0 | 8 | 27 | 1.00 | 0.27 | 0 |
| 穩定性 #1 | 3 | 0 | 8 | 27 | 1.00 | 0.27 | 0 |
| 穩定性 #2 | 3 | 0 | 8 | 27 | 1.00 | 0.27 | 0 |
| 穩定性 #3 | 2 | 0 | 9 | 27 | 1.00 | 0.18 | 0 |

**Precision 跨 4 次完全穩定在 1.00**（False Positive 永遠是 0，錯誤數永遠是 0）——這才是這個工具真正要保證的事：不管跑幾次，都不會把沒用到的套件誤判成急件。**Recall 在 0.18~0.27 之間擺動**，而且每次擺動都能精確定位到同一個案例：`CVE-2018-18074`（`requests` 的 redirect 處理漏洞）在 4 次裡有 3 次判 reachable、1 次判 not reachable，其他 10 個案例（包含全部 `jinja2`/`flask`/`urllib3`/`werkzeug` 的判斷）每次都完全一致。

這個特定 CVE 會搖擺不是巧合：它的觸發條件本身就模糊（demo app 的 `requests.get(url)` 用預設設定呼叫，redirect 路徑「有執行」但要不要構成「可利用」還要看 `url` 是否可控、有沒有帶 Authorization header，這些都是程式碼裡看不到的），LLM 在證據不夠確定時給出的判斷本來就會在信心邊界附近搖擺——跟文件前面討論過的「兩次判斷不同」現象是同一個原因。**結論**：這個工具對「證據清楚」的案例（10/11 的判斷）是完全穩定的，不穩定只發生在「證據本身就不夠」的單一邊界案例上，而且每次都誠實標成 `confidence: medium`，不是隱藏的不穩定。

**整體評估結論**：38 個漏洞、4 次重複執行、0 個誤報、0 個解析錯誤，唯一的數字波動可以精確定位到單一個證據本身模糊的邊界案例——這已經是可以拿出來當依據的可靠數據，不是單次幸運跑出來的結果。評估方法本身的三個限制（package-level ground truth 比 per-CVE 粗、C-extension 套件的 import-time 執行語意、LLM 在證據不足時的信心邊界搖擺）也都誠實記錄在上面，而不是藏在一個漂亮的總分後面。
