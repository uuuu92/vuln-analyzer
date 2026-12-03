# vuln-analyzer

AI 輔助漏洞分析與修補排序工具 — 用現成掃描工具（Trivy）找出程式碼依賴中的已知 CVE，再用 LLM 做「情境化分析」判斷這些漏洞在目標專案裡是否真的有被呼叫到，進而排出修補優先序並生成建議文字。

**不做自動修補**：所有輸出都是人類可讀的建議（報告、建議的升級版本），實際是否升級/修改永遠由使用者自己決定並執行。

完整架構設計、技術選型理由、MVP 範圍界定與實作步驟，見 [ARCHITECTURE.md](ARCHITECTURE.md)。

## 現況

Pipeline 已完整串起來（Scanner → Context Locator → LLM 情境分析 → Risk Ranker → Report Generator），對應 ARCHITECTURE.md §6 全部 9 個步驟。評估用的 precision/recall（步驟 10）和更完整的文件（步驟 11）還沒做。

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

**預設（API 模式，會呼叫 Claude API，有費用，估算見 [ARCHITECTURE.md §2.1](ARCHITECTURE.md#21-llm-費用估算)）：**

```powershell
python -m vuln_analyzer.cli <目標 repo 路徑> -o report.md
```

**手動模式（不用 API key，不花錢，要自己把 prompt 貼給 LLM）：**

```powershell
python -m vuln_analyzer.cli <目標 repo 路徑> -o report.md --llm-mode manual --manual-dir manual_llm_runs
```

第一次跑會把每個漏洞的 prompt 存成 `manual_llm_runs/*.prompt.md`，並印出哪些漏洞還缺回覆。把 prompt 內容貼給 LLM，將回覆的 JSON 存成同名的 `*.response.json`，用同一條指令再跑一次就會把報告生出來。

`scripts/manual_llm_run.py` 是這個手動流程的輕量版工具（`generate`/`show`/`api` 三個子指令），開發時用來快速檢查某一步的中間結果。
