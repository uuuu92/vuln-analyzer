# ARCHITECTURE — AI 輔助漏洞分析與修補排序工具

> 範圍限定於「程式碼依賴漏洞掃描 + LLM 情境化分析 + 風險排序 + 修補建議文字」，不含「本機整台電腦掃描」的延伸版本——那是確定此 MVP 跑得通之後的下一步擴充，不在本次設計範圍內。

## 1. 設計原則

1. **確定性比對找漏洞，LLM 只做情境判斷**：「這個套件版本有沒有已知 CVE」永遠由掃描工具（資料庫比對）回答，絕不讓 LLM 自由判斷或產生 CVE 編號。LLM 拿到的永遠是「已確定存在的漏洞清單」，任務只是：這個漏洞在這份程式碼的實際使用情境下有沒有可能被利用、該怎麼排序、怎麼用人話解釋給開發者看。
2. **自動化程度看動作是否可逆，不看風險高低**：本工具目前所有輸出都是「文字建議」（報告、修補指令字串），不存在任何一個步驟會自動改動使用者的程式碼、相依套件版本或系統設定。即使 LLM 給出「建議立即升級」這種高風險判斷，執行與否永遠留給人；原因是「產生建議文字」是可逆動作（刪掉重跑就好），「真的跑 upgrade」才是需要人工確認的不可逆動作。

這兩條原則直接決定了下面每個模組的邊界：掃描模組和 LLM 模組永遠是分開的、報告模組永遠停在「建議」這一步。

## 2. 技術選型與理由

| 項目 | 選型 | 理由 |
|---|---|---|
| 掃描引擎 | **Trivy**（CLI，subprocess 呼叫） | 業界現成工具，支援掃 repo/filesystem/image 找已知 CVE，輸出結構化 JSON；作品集重點是「怎麼用掃描結果做風險判斷」，不是重造一個掃描器，用現成工具把履歷故事說清楚（知道什麼該自己做、什麼該用現成方案）就是加分項，不是減分項 |
| 主語言 | **Python** | LLM SDK（Anthropic/OpenAI 官方 SDK）、JSON/CLI 工具生態成熟，開發速度快；資工新鮮人作品集不需要用語言選型證明什麼，把時間花在架構和評估方法上 |
| LLM | **Claude API**（`anthropic` SDK），介面抽象留一層方便之後換 OpenAI | 直接呼叫現成 API 起步，不自己微調模型；MVP 階段每個漏洞的判斷是獨立、無狀態的分類+摘要任務，用 prompt engineering 就夠，不需要微調 |
| 程式碼情境定位 | **靜態 grep/AST 比對**（先支援 1-2 種語言，如 Python/JS 的 import 與呼叫點） | 「RAG」在 MVP 階段不需要向量資料庫，只需要把「這個套件在哪裡被 import、在哪裡被呼叫」的程式碼片段抓出來餵給 LLM 當 context；向量檢索留給之後有多個大型 repo 要查時再加，MVP 先用最簡單能動的方法 |
| 漏洞資料來源 | Trivy 內建的 CVE 資料庫輸出（描述、CVSS、修復版本） | 不用另外接 NVD/OSV API，Trivy 掃描結果已經夠用，減少外部依賴 |
| 資料儲存 | 掃描結果與報告先落地成 **JSON/Markdown 檔案**，不上資料庫 | MVP 單次掃描單次報告，沒有多次掃描比較或多使用者需求，先別引入 SQLite 這種額外複雜度 |
| 介面 | **CLI** | 展示核心邏輯用 CLI 最快；Web UI 是明確的 stretch goal，不是 MVP |

### 2.1 LLM 費用估算

Claude API 是用量計費（依 token 數），跟 Claude.ai 訂閱無關，沒有免費額度，需先儲值。API key 存放在本機 `.env`（已列入 `.gitignore`），絕不進版控。

| 模型 | 輸入 $/1M tokens | 輸出 $/1M tokens | 用途 |
|---|---|---|---|
| Claude Haiku 5.5 | $0.10 | $0.50 | **MVP 預設**：情境化分析是獨立、無狀態的單次分類+摘要任務，不需要最強模型 |
| Claude Sonnet 5.5 | $2.00 | $10.00 | 若 Haiku 判斷品質不夠時的備選，之後再評估 |

成本估算：每個漏洞的 prompt（CVE 描述+程式碼片段）約數百~1000+ tokens，單次掃描若有 20-30 個漏洞，整次分析成本約在美金幾分錢等級，對 side project 而言可忽略。兩個可進一步壓低成本的機制（先記錄，MVP 不急著做）：
- **Prompt caching**：固定的 system prompt/範例若重複使用可快取，降低重複呼叫成本
- **Batch API**：非即時情境（跑完掃描後批次送出分析請求）可用 Batch API，便宜 50%

## 3. 系統架構 / 資料流

```
                    ┌────────────────────┐
  使用者輸入         │  目標：本地 git repo │
  （路徑/設定）  ──► │  （或容器 image）    │
                    └─────────┬──────────┘
                              │
                    ┌─────────▼──────────┐
                    │ 1. Scanner Wrapper  │  ← 確定性層
                    │   (trivy_runner.py) │
                    │  呼叫 Trivy subprocess│
                    │  解析 JSON 成內部模型 │
                    └─────────┬──────────┘
                              │ List[Finding]
                              │ (CVE id, 套件, 現有版本,
                              │  修復版本, CVSS, 官方描述)
                    ┌─────────▼──────────┐
                    │ 2. Context Locator  │  ← 確定性層
                    │  (code_locator.py)  │
                    │  在目標 repo 裡找這個 │
                    │  套件的 import/呼叫點 │
                    └─────────┬──────────┘
                              │ Finding + ContextInfo
                              │ (有沒有被 import、呼叫片段)
                    ┌─────────▼──────────┐
                    │ 3. LLM 情境分析層    │  ← 判斷層（唯一用 LLM 的地方）
                    │  (llm/client.py)    │
                    │  輸入：CVE描述+呼叫片段│
                    │  輸出：可利用性判斷、  │
                    │  排序理由、修補建議文字 │
                    └─────────┬──────────┘
                              │ Finding + Verdict
                    ┌─────────▼──────────┐
                    │ 4. Risk Ranker      │  ← 確定性規則層
                    │  (risk/ranker.py)   │
                    │  CVSS + 是否可達 →   │
                    │  合併成優先序分數     │
                    └─────────┬──────────┘
                              │ List[RankedFinding]（已排序）
                    ┌─────────▼──────────┐
                    │ 5. Report Generator │
                    │ (report/markdown_   │
                    │  report.py)         │
                    │  輸出 Markdown 報告   │
                    │  （不執行任何修補動作） │
                    └─────────┬──────────┘
                              │
                        人工閱讀 → 自行決定是否採納修補建議
```

模組邊界對應第 1 節的兩個原則：
- 模組 1、2、4 全部是確定性邏輯（呼叫既有工具、字串/AST 比對、分數運算），不碰 LLM。
- 模組 3 是唯一呼叫 LLM 的地方，輸入永遠是「已確定存在的漏洞」，輸出永遠是「判斷與建議文字」，不負責判斷漏洞是否存在。
- 模組 5 只產生報告檔案，不存在任何「自動執行」路徑。

## 4. MVP 範圍界定

### 包含在 MVP

- 掃描目標：單一本地 git repo（程式碼依賴層級的已知 CVE，透過 Trivy）
- 針對每個掃到的漏洞，靜態判斷「套件是否真的被程式碼 import/呼叫」（先支援 Python 和 JavaScript/Node 兩種常見語言即可，不求全語言覆蓋）
- 呼叫 LLM 做情境化可利用性判斷 + 生成排序理由與修補建議文字（例如「建議升級到 x.y.z」），純文字輸出
- 依「CVSS 分數 + 是否可達」合併出的優先序，產出排序後的 Markdown 報告
- 評估方法：準備一個小型測試 repo，故意放「有漏洞但未被呼叫」與「有漏洞且被呼叫」兩類函式，計算工具判斷可利用性的 precision/recall，作為履歷可以量化的成果

### 明確不包含在 MVP（留作之後擴充，不在這次設計範圍內）

- 本機整台電腦掃描（OS 設定、開啟的 port、啟動項目、CIS Benchmark 比對）
- EPSS 實際被利用機率整合
- 任何形式的自動修補執行（跑 upgrade 指令、改設定、改程式碼）——目前連「產生指令讓使用者按確認執行」這層都不做，MVP 只到「文字建議」
- 向量資料庫 / Embedding-based RAG
- Web UI / Dashboard
- 多次掃描歷史比較、資料庫持久化
- CI/CD 整合（GitHub Action 等）
- 掃描容器 image（技術上 Trivy 支援，但 MVP 先只驗證 repo 掃描這條路徑，image 掃描留給之後）

## 5. 資料夾結構

```
vuln-analyzer/
├── README.md
├── ARCHITECTURE.md
├── requirements.txt
├── .env.example                     # ANTHROPIC_API_KEY 範本，真正的 .env 不進版控
├── src/
│   └── vuln_analyzer/
│       ├── __init__.py
│       ├── cli.py                   # 進入點，解析參數（目標路徑、輸出路徑）
│       ├── models.py                # 共用 dataclass：Finding / ContextInfo / Verdict / RankedFinding
│       ├── scanner/
│       │   ├── __init__.py
│       │   └── trivy_runner.py      # subprocess 呼叫 trivy，解析 JSON
│       ├── context/
│       │   ├── __init__.py
│       │   └── code_locator.py      # 找套件在目標 repo 的 import/呼叫點
│       ├── llm/
│       │   ├── __init__.py
│       │   ├── client.py            # Claude API 呼叫封裝
│       │   └── prompts/
│       │       └── context_analysis.md
│       ├── risk/
│       │   ├── __init__.py
│       │   └── ranker.py            # CVSS + 可達性 → 優先序分數
│       └── report/
│           ├── __init__.py
│           └── markdown_report.py
├── tests/
│   ├── fixtures/
│   │   ├── sample_trivy_output.json
│   │   └── demo_vulnerable_repo/    # 內含「用到的漏洞套件」與「沒用到的漏洞套件」各一個，供 precision/recall 評估
│   ├── test_scanner.py
│   ├── test_context.py
│   └── test_ranker.py
└── examples/
    └── sample_report.md             # 一份跑完的範例報告，放在 README 裡展示
```

## 6. 實作步驟大綱

依下列順序實作，每一步都要能跑出可驗證的中間結果，不要跳著做：

1. **打底環境**：建立 `src/vuln_analyzer` 套件骨架、`requirements.txt`、安裝 Trivy CLI，確認可以手動跑 `trivy fs <目標repo>` 拿到 JSON 輸出
2. **Scanner Wrapper**（確定性層）：寫 `trivy_runner.py`，subprocess 呼叫 Trivy、解析 JSON 成 `Finding` dataclass（CVE id、套件、版本、CVSS、描述）；用一份固定的 `sample_trivy_output.json` fixture 寫單元測試，先不依賴真的掃描
3. **準備評估用測試 repo**：建一個小型 demo repo，裡面刻意放「用到漏洞套件」和「有漏洞但沒被呼叫」兩種情況各一個，作為之後驗證 precision/recall 的 ground truth
4. **Context Locator**（確定性層）：寫 `code_locator.py`，對目標 repo 做靜態 grep/import 比對，判斷某套件是否被實際 import/呼叫，並抓出呼叫片段；拿步驟 3 的 demo repo 跑測試，確認「有用到/沒用到」能正確分辨
5. **串起步驟 2+4**：跑一次真實 Trivy 掃描 → 過一遍 Context Locator，先用 `print`/存 JSON 看中間結果是否合理，這時還沒有 LLM 介入
6. **LLM 情境分析層**：設計 prompt（CVE描述+呼叫片段 → 可利用性判斷+理由+修補建議文字）。**實作決定（2026-12）**：先做「手動模式」——`write_prompt_files()` 把每個漏洞的 prompt 存成檔案，人工貼到 Claude.ai 聊天視窗，再把回覆的 JSON 存成對應的 `.response.json`，`read_verdict_responses()` 讀回來；這樣在確定 prompt 設計和輸出格式真的好用之前不花一分錢。prompt 範本與 JSON 解析邏輯（`parse_verdict_response()`）跟之後要接的 API 模式共用，之後接 Claude API 只要多加一個呼叫函式，不用重寫這層
7. **Risk Ranker**：寫 CVSS + 可達性判斷 → 優先序分數的合併規則，純函式邏輯，寫單元測試覆蓋幾種組合（高CVSS可達、高CVSS不可達、低CVSS可達...）
8. **Report Generator**：把排序後的結果輸出成 Markdown 報告，先求可讀，不求美觀
9. **CLI 串整條 pipeline**：`cli.py` 接受目標 repo 路徑，依序呼叫 1→2→4→6→7→8，產出最終報告檔案，跑通端到端流程
10. **評估 precision/recall**：拿步驟 3 的 demo repo 跑完整 pipeline，比對 LLM 的可利用性判斷跟 ground truth，算出 precision/recall 數字，這是履歷可以量化的成果
11. **補 README + 範例報告**：寫使用說明、放一份 `examples/sample_report.md`，把步驟 10 的評估數字也寫進 README

## 7. 之後的擴充路徑（不在本次設計，僅記錄方向）

待 MVP 跑通、precision/recall 評估數字出來之後，再考慮往「本機整台電腦掃描」延伸：加入系統盤點層（已安裝軟體、設定）、CIS Benchmark 比對、EPSS 分數，並在「自動化看可逆性」原則下，規劃一個嚴格白名單 + 使用者確認的修補執行層。這些都是確定 MVP 架構和評估方法站得住之後才需要處理的問題。

### 考慮過但暫不做：打包成獨立執行檔（2026-12）

評估過用 PyInstaller 之類工具把 CLI 打包成單一執行檔，結論是**現階段不做**：

- **外部依賴 Trivy 省不掉**：工具本身是呼叫 Trivy subprocess，Trivy 是獨立的 Go 二進位檔，不會（也不該）被打包進 Python exe 裡——它有自己的 CVE 資料庫更新機制。所以不管打包與否，使用者都還是要自己裝 Trivy，這一步的門檻打包解決不了。
- **目標受眾是開發者**：這是給會寫程式、會裝 Python 環境的人用的 CLI 工具，不是給完全不懂技術的終端使用者，`pip install -e .` 對這個受眾沒有額外門檻。
- **portfolio 展示價值**：標準 Python 套件結構（`pip install` + 清楚的 README）比單一 exe 黑盒子更能展示工程能力，也更容易讓人看懂原始碼、跑測試。
- **維護成本不對稱**：打包需要額外處理跨平台建置（Windows/Mac/Linux 各一份）、PyInstaller spec 檔、打包後 `.env` 讀取路徑的變化、CI 多一條打包流程——這些成本目前換不到對應的需求。

若未來情境變成「要給完全不會裝 Python 的非技術使用者一鍵掃描」，才值得重新評估打包；目前 MVP 定位（技術履歷作品 + 開發者用 CLI）用不到。
