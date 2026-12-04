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
| demo_vulnerable_repo_2 | `cryptography` | **被 import，但程式碼裡從沒呼叫任何函式** | not reachable |
| demo_vulnerable_repo_2 | `urllib3` | 只在 requirements.txt 裡，完全沒被 import | not reachable |

第三種情況（`cryptography`，import 了但沒呼叫）是刻意加的：想驗證模型會不會只因為看到一行 `import` 就被誤導成「可利用」，而不是真的去看有沒有實際呼叫。

用 `scripts/eval_precision_recall.py` 跑一次（會呼叫真的 Claude API，兩個 repo 合計約 38 個漏洞）：

| | 結果 |
|---|---|
| True Positive | 2 |
| False Positive | 3 |
| False Negative | 9 |
| True Negative | 24 |
| **Precision** | **0.40** |
| **Recall** | **0.18** |

**這次數字比第一版（只有 requests/flask，Precision 1.00）差，但更誠實、更有參考價值**，原因拆開來看：

- **3 個 False Positive 全部來自 `cryptography`**（10 個 CVE 裡有 3 個被判成 reachable，即使程式碼只有一行 `import cryptography` 完全沒呼叫任何函式）。拿其中一個實際回覆來看，模型的理由是：「`cryptography` 把 OpenSSL 靜態打包進 wheel 裡，只要 import 這個套件，受影響的 OpenSSL 版本就已經被載入記憶體，不需要呼叫任何特定函式」——這其實是**技術上合理的判斷**，只是我原本設的 ground truth（「沒呼叫 = not reachable」）對這種「C extension 把漏洞程式碼在載入時就執行」的套件類型來說**本身就太粗糙**。這是這次擴充測試集意外挖到的一個方法論限制：「import 但沒呼叫」這個分類，對純 Python 套件（像 requests/flask）跟對包著原生函式庫的套件（像 cryptography）意義不一樣，不能用同一條 ground truth 規則判。
- **Recall 偏低的部分延續第一版的已知原因**：`jinja2` 的 6 個 CVE 全部被判 not reachable（即使套件真的被呼叫），實際看其中一個理由：`CVE-2019-10906` 是 `SandboxedEnvironment` 的 sandbox escape，但 demo app 用的是普通 `jinja2.Template(...).render(...)`，根本沒用到 sandbox，模型正確判斷這個特定漏洞路徑沒被觸發——跟 `requests` 的情況一樣，是「套件層級」ground truth 太粗，不是模型判斷錯。

**結論**：擴大測試集不是為了讓數字變好看，而是真的多發現了一個有價值的限制——目前的 package-level ground truth 設計沒有考慮到「C extension / 原生函式庫包裝」這類套件 import 時就可能執行到漏洞程式碼的情況。這比維持原本「只測兩個乾淨案例、拿到漂亮數字」更值得寫進履歷：展示的是「知道怎麼設計測試去找自己方法論的破綻」，而不是只秀一個單一的漂亮指標。

另外，擴大測試集過程中也抓到一個真實的穩定性問題：某次呼叫因為模型的 extended thinking 把 `max_tokens=1024` 的額度吃完，導致還沒寫出 JSON 回覆就被截斷，解析失敗。修法是把 `max_tokens` 提高到 2048，並讓錯誤訊息附上 `stop_reason` 和原始回覆片段，方便之後排查類似問題（見 [`client.py`](src/vuln_analyzer/llm/client.py)）。
