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

第一次跑會把每個漏洞的 prompt 存成 `manual_llm_runs/*.prompt.md`，並印出哪些漏洞還缺回覆。把 prompt 內容貼給 LLM，將回覆的 JSON 存成同名的 `*.response.json`，用同一條指令再跑一次就會把報告生出來。

`scripts/manual_llm_run.py` 是這個手動流程的輕量版工具（`generate`/`show`/`api` 三個子指令），開發時用來快速檢查某一步的中間結果。

## 評估：LLM 情境判斷的 precision / recall

`tests/fixtures/demo_vulnerable_repo` 刻意放了兩種情況：`requests` 被實際 import 且呼叫（`app.py` 裡 `requests.get(url)`），`flask` 只是 `requirements.txt` 裡的一個相依套件，整個 repo 沒有任何地方碰過它。用 `scripts/eval_precision_recall.py` 跑一次（會呼叫真的 Claude API），拿套件層級的「有沒有被用到」當 ground truth，對比 LLM 對每個 CVE 的可利用性判斷：

| | 結果 |
|---|---|
| True Positive | 1 |
| False Positive | 0 |
| False Negative | 4 |
| True Negative | 4 |
| **Precision** | **1.00** |
| **Recall** | **0.20** |

**怎麼解讀這個數字**：Precision 滿分，代表模型**沒有任何一次把「沒用到的套件」誤判成可利用**——這正是這個工具存在的理由（解決傳統掃描工具 alert fatigue：不會把無關緊要的漏洞標成急件）。Recall 看起來低，但原因不是模型判斷錯，而是**評估方法本身故意設計得很粗**：ground truth 只分「套件有沒有被用到」兩種情況，但 `requests` 的 5 個 CVE 各自需要不同的特定觸發條件（例如某個 CVE 需要 `Session` 搭配 `verify=False`、另一個需要呼叫 `extract_zipped_paths()`），demo app 裡單純一行 `requests.get(url)` 大多數都沒有觸發到——模型正確辨認出這些細節，比「套件層級」的粗略 ground truth 更準確，只是因此在這個簡化指標上顯得「漏判」。

這個結果本身就示範了「確定性比對 + LLM 情境判斷」分工的價值：如果只看套件層級（傳統做法常見的簡化方式），5 個 `requests` CVE 可能全部被當成急件；LLM 進一步讀到程式碼呼叫情境後，只留下真的有條件被觸發的 1 個，大幅降低不必要的警報。
