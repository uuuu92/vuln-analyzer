# vuln-analyzer

AI 輔助漏洞分析與修補排序工具 — 用現成掃描工具（Trivy）找出程式碼依賴中的已知 CVE，再用 LLM 做「情境化分析」判斷這些漏洞在目標專案裡是否真的有被呼叫到，進而排出修補優先序並生成建議文字。

**不做自動修補**：所有輸出都是人類可讀的建議（報告、建議的升級版本），實際是否升級/修改永遠由使用者自己決定並執行。

完整架構設計、技術選型理由、MVP 範圍界定與實作步驟，見 [ARCHITECTURE.md](ARCHITECTURE.md)。

## 現況

目前為架構規劃階段，程式骨架已建立，pipeline 尚未實作（進度對應 ARCHITECTURE.md §6 的步驟 1）。

## 設定

```powershell
pip install -r requirements.txt
copy .env.example .env
# 編輯 .env，填入你自己的 ANTHROPIC_API_KEY（絕對不要把 .env 加入版控）
```

另需安裝 [Trivy](https://github.com/aquasecurity/trivy) CLI 並確認可執行：

```powershell
trivy --version
```

## 使用（開發中，尚未可用）

```powershell
python -m vuln_analyzer.cli <目標 repo 路徑> -o report.md
```
