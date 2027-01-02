# GhostCheck — Product Backlog (AI-Era Security)

> 本文件為 GhostCheck 後續版本的 **產品待辦清單**，聚焦於 AI 開發時代特有的安全風險。
> 每個 Feature 標記優先順序 (P0=必做, P1=重要, P2=加分) 及預估版本歸屬。
> 狀態: 🟢 Ready | 🟡 Needs Refinement | 🔴 Blocked | ✅ Done

---

## 戰略定位

GhostCheck 的核心差異化：**不只是另一個 SAST 工具，而是第一個為「用 AI 寫 code 的開發者」設計的安全掃描器。**

傳統工具掃描的是人寫的程式碼。GhostCheck 掃描的是：
1. **AI 產生的程式碼** — 幻覺套件、不安全模式
2. **AI Agent 的設定與行為** — Agent rules injection、MCP tool poisoning
3. **AI 開發工作流本身** — 供應鏈信任、權限邊界、資料洩漏

---

## 已完成版本

| 版本 | 主題 | 狀態 |
|------|------|------|
| v0.1.0 | MVP (幻覺偵測 + 密鑰掃描) | ✅ |
| v0.2.0 | Docker + Git Hooks | ✅ |
| v0.3.0 | AST + 離線模式 + 安全強化 | ✅ |
| v0.4.0 | CI/CD + SARIF | ✅ |
| v0.5.0 | JS AST + 嚴重度引擎 + .env | ✅ |
| v0.6.0 | Zero-Config + Git Diff + Baseline | ✅ |
| v0.7.0 | IaC + CI/CD Audit + Firebase + Plugin | ✅ |
| v0.8.0 | AI Agent Security Foundation | ✅ |
| v0.9.0 | High Performance & Red Team Hardening | ✅ |
| v1.0.0 | Presets & Robust Baseline Framework | ✅ |
| v1.1.0 | AST Suppressions & Ignore Hardening | ✅ |
| v1.2.0 | Agent Rule Auditing & Prompt Template Protection | ✅ |
| v1.2.1 | Usability, DX, and Context Inflation Hardening | ✅ |
| v1.2.2 | P0/P1/P2 Security & Quality Hardening | ✅ |
| v1.2.3 | Pre-Mortem, Tenth Man & Expert Hardening | ✅ |
| v1.2.4 | Expert Roundtable & VCS Ignore Hardening | ✅ |
| v1.2.5 | SARIF URI Normalization & Atomic Cache Persistence | ✅ |
| v1.2.6 | AST Constant Folding & AI Data Exfiltration Scanner | ✅ |
| v1.2.7 | Anthropic MCP Deep Defense & Root Mount Hardening | ✅ |
| v1.2.8 | Multi-Framework Simulation & Agent Rules Defensive Context | ✅ |
| v1.2.9 | Tenth Man Release Verification & Lockfile Hardening | ✅ |
| v1.2.10 | Demo Exemption Hardening, Release Alignment & SSoT Synchronization | ✅ |
| v1.2.11 | Comprehensive Tenth-Man Audit Remediation, OWASP Mapping & Preset Parity | ✅ |
| v1.2.12 | DX, Stability & False-Positive Overhaul | ✅ |
| v1.2.13 | Pragmatic DX, Offline Circuit Breaker & Zero-Bloat Polish | ✅ |
| v1.2.14 | Skill Frontmatter Parity, Proxy Opener Reset & CI Resilience Hardening | ✅ |
| v1.2.15 | Tenth-Man 深度審計、並行加固與 Baseline 對齊 | ✅ |
| v1.3.0 | Purple Shield & Agentic Boundary Guard (RAG/Memory, Multimodal/Polyglot, Env/Egress) | ✅ |
| v1.3.1 | Core Engine Wiring, False-Positive Elimination & Concurrency Hardening | ✅ |
| v1.3.2 | SecretScanner Multi-Secret Hardening, Modern AI Key Precision & Context Masking Safety | ✅ |
| v1.3.3 | Security Hardening, Zero-Leak Secret Stripping, Report XSS/SARIF Compliance & Core Isolation | ✅ |
| v1.3.4 | Wave 2 Audit Remediation: SilentInstaller Hardening, O(N) Regex Rewrites & Multimodal/DataExfil Precision | ✅ |
| v1.3.5 | Epic 11 Closure & Full-Codebase Audit Remediation (Config/Cache/SeverityEngine, Zero-Leak IaC/CI, OWASP LLM09, Core & AI Checker Security Hardening) | ✅ |
| v1.4.0 | Instant Onboarding (`ghostcheck demo`, `--no-cache`, Clear Verdicts), Engine Speedup & Epic 12 Precision Hardening (E12-F1–E12-F5) | ✅ |

---

## Backlog: AI-Era Security Features

---

### 🏷️ Epic 1: MCP (Model Context Protocol) Security Scanner

> **為什麼重要**: MCP 讓 AI Agent 從「只能生文字」變成「能操作檔案、呼叫 API、執行指令」。
> 這意味著 prompt injection 的危害從「產生不良文字」升級為「遠端程式碼執行」。
> 目前沒有任何開源工具專門掃描 MCP 設定的安全性。

| # | Feature | 優先 | 版本 | 狀態 | 說明 |
|---|---------|------|------|------|------|
| E1-F1 | **MCP Server Config Auditor** | P0 | v0.8.0 | ✅ | 掃描 `mcp.json` / `mcp_config.json` / `.cursor/mcp.json` / VS Code MCP 設定，偵測：<br>- 繫結 `0.0.0.0` 而非 `127.0.0.1` (NeighborJack) → CRITICAL<br>- 缺少認證/token 的 MCP server → HIGH<br>- 使用 `stdio` transport 搭配 `npx` 執行未固定版本套件 → HIGH<br>- `env` block 中明文寫入 API keys → CRITICAL |
| E1-F2 | **MCP Tool Poisoning Detector** | P0 | v0.8.0 | ✅ | 掃描 MCP server 原始碼 (Python/TS)，偵測 tool description 中的隱藏指令：<br>- Tool description 含 `<IMPORTANT>` / invisible Unicode / base64 payload → CRITICAL<br>- Tool description 長度異常 (>500 chars) 可能藏有 injection → MEDIUM<br>- Parameter description 含 injection pattern (`ignore previous`, `you must`) → HIGH |
| E1-F3 | **MCP Permission Boundary Checker** | P1 | v0.9.0 | ✅ | 分析 MCP server 宣告的 capabilities vs 實際行為：<br>- Server 宣稱 read-only 但 code 中有 `fs.writeFile` / `os.remove` → HIGH<br>- Server 存取的路徑超出宣告 scope → MEDIUM<br>- Server 對外發送 HTTP 請求至非白名單域名 → HIGH |
| E1-F4 | **MCP Rug Pull Detection** | P2 | v1.0.0 | ✅ | 監控 MCP server 設定：偵測異常長度的工具描述（隱藏 Payload）以及使用未經授權的自定義 Registry。 |

---

### 🏷️ Epic 2: AI Agent Rules Security (AGENTS.md / .cursorrules)

> **為什麼重要**: Agent rules 檔案本質上是「被自動注入到 LLM system prompt 的程式碼」。
> 攻擊者只需在 repo 裡放一個惡意 `.cursorrules`，任何用 AI IDE 開啟該 repo 的開發者就會被控制。
> GhostCheck 已有基本的 Agent Rules Linter (v0.1.0)，現在需要大幅擴展。

| # | Feature | 優先 | 版本 | 狀態 | 說明 |
|---|---------|------|------|------|------|
| E2-F1 | **Agent Rules Injection Scanner (強化版)** | P0 | v0.8.0 | ✅ | 擴展現有 `agent_rules.py`，新增偵測：<br>- 隱藏的 prompt injection patterns (invisible chars, Unicode RTL, zero-width spaces) → CRITICAL<br>- 指示 agent 讀取 `~/.ssh/`, `~/.aws/`, `.env` 等敏感路徑 → CRITICAL<br>- 指示 agent 發送 HTTP 請求至外部 URL → HIGH<br>- 指示 agent 執行 `curl`, `wget`, `nc`, `base64` 等危險指令 → HIGH<br>- 指示 agent 繞過安全檢查 (`skip review`, `ignore warnings`, `auto-approve`) → MEDIUM |
| E2-F2 | **Multi-Format Rules Support** | P1 | v0.8.0 | ✅ | 擴展掃描範圍至所有 AI IDE 設定檔格式：<br>- `.cursorrules` / `.cursor/rules/*.mdc`<br>- `AGENTS.md` / `.agents/*.md`<br>- `.github/copilot-instructions.md`<br>- `.windsurf/rules/*.md`<br>- `CLAUDE.md` / `.claude/settings.json`<br>- `.gemini/settings.json` / `GEMINI.md`<br>- `.aider/config.yml` |
| E2-F3 | **Cross-File Influence Analysis** | P2 | v1.0.0 | ✅ | 偵測 Agent Rules 檔案內對其他檔案的引用（include/reference/import），確保引用鏈安全。 |

---

### 🏷️ Epic 3: LLM Supply Chain Security

> **為什麼重要**: 傳統 supply chain (npm/PyPI) 已有許多工具。
> 但 AI 時代新增了全新的供應鏈：model weights, LoRA adapters, prompt templates, MCP servers, AI plugins。
> 這些都是「黑盒」元件，傳統的 CVE 掃描完全無法覆蓋。

| # | Feature | 優先 | 版本 | 狀態 | 說明 |
|---|---------|------|------|------|------|
| E3-F1 | **AI Dependency Manifest Scanner** | P0 | v0.8.0 | ✅ | 掃描 AI 專案特有的 dependency 宣告：<br>- `mcp.json` 中的 MCP server → 驗證 npm/pip 套件是否存在<br>- LangChain / LlamaIndex `requirements.txt` → 已知 CVE 檢查<br>- `docker-compose.yml` 中的 LLM inference server (ollama, vllm, text-generation-inference) → 版本安全<br>- `.env` 中的 model name → 驗證 Hugging Face model 是否存在 (防幻覺) |
| E3-F2 | **Prompt Template Injection Scanner** | P1 | v0.9.0 | ✅ | 掃描專案中的 prompt template 檔案 (`.prompt`, `.jinja2`, `prompts/`目錄)：<br>- 偵測 template 中缺少 input sanitization placeholder → MEDIUM<br>- 偵測 template 允許使用者直接控制 system prompt → HIGH<br>- 偵測 hardcoded API keys 在 prompt 字串中 → CRITICAL |
| E3-F3 | **Model Provenance Checker** | P2 | v1.0.0 | ✅ | 掃描 Model 設定檔（Modelfile/Config）：偵測使用未經驗證或不具信譽的第三方 Namespace 模型來源。 |

---

### 🏷️ Epic 4: Agentic Workflow Security

> **為什麼重要**: 越來越多團隊讓 AI Agent 直接寫 code、建 PR、部署應用。
> 這些 workflow 如果缺乏安全邊界，就等於給了 AI 無限信用卡。

| # | Feature | 優先 | 版本 | 狀態 | 說明 |
|---|---------|------|------|------|------|
| E4-F1 | **Excessive Agency Detector** | P0 | v0.8.0 | ✅ | 偵測 AI Agent 設定中過度寬鬆的權限：<br>- GitHub Actions 中 AI bot 使用 `GITHUB_TOKEN` 且有 `contents: write` + `pull-requests: write` → HIGH<br>- Agent rules 指示 `auto-apply`, `auto-run`, `no confirmation` → HIGH<br>- Dockerfile 中以 `root` 運行 AI agent service → CRITICAL<br>- CI/CD pipeline 中 AI agent 可直接 deploy to production → CRITICAL |
| E4-F2 | **AI-Generated Code Marker** | P1 | v0.9.0 | ✅ | 偵測可能由 AI 生成但未被審查的程式碼：<br>- 偵測 `// Generated by` / `# Auto-generated` 等標記<br>- 偵測 commit message 含 AI 工具名稱 (`Copilot`, `Cursor`, `Claude`) 但缺少 review 標記<br>- 生成 AI-authored code coverage 報告 |
| E4-F3 | **Data Exfiltration via AI Channel** | P1 | v0.9.0 | ✅ | 擴展現有 exfiltration 偵測至 AI 特有管道：<br>- 偵測將敏感資料作為 prompt 傳送給 LLM API → HIGH<br>- 偵測 MCP server 將本地檔案內容回傳 → MEDIUM<br>- 偵測 agent 輸出被直接寫入可公開存取的位置 → HIGH |
| E4-F4 | **Human-in-the-Loop Verification** | P2 | v1.0.0 | ✅ | 偵測高風險或破壞性指令（rm, forced push）是否在規則中缺乏「人工確認」或「審查」等安全邊界字眼。 |

---

### 🏷️ Epic 5: OWASP LLM Top 10 Compliance Scanner

> **為什麼重要**: OWASP LLM Top 10 (2025) 已成為 AI 應用安全的業界標準。
> 提供合規掃描報告將大幅提升 GhostCheck 的企業價值。

| # | Feature | 優先 | 版本 | 狀態 | 說明 |
|---|---------|------|------|------|------|
| E5-F1 | **LLM01: Prompt Injection Detection** | P0 | v0.8.0 | ✅ | 整合 E2 (Agent Rules) + E1-F2 (Tool Poisoning) 的偵測結果，對應 LLM01 |
| E5-F2 | **LLM02: Sensitive Info Disclosure** | P0 | v0.8.0 | ✅ | 整合現有 secret scanner + E4-F3 (Data Exfil)，偵測 AI 管道中敏感資訊洩漏 |
| E5-F3 | **LLM03: Supply Chain** | P0 | v0.8.0 | ✅ | 整合 E3 (AI Supply Chain) + 既有幻覺偵測，對應 LLM03 |
| E5-F4 | **LLM06: Excessive Agency** | P0 | v0.8.0 | ✅ | 整合 E4-F1，對應 LLM06 |
| E5-F5 | **LLM09: Misinformation (Hallucination)** | P0 | v0.8.0 | ✅ | 整合既有 hallucination checker，對應 LLM09 |
| E5-F6 | **OWASP LLM Compliance Report** | P1 | v0.9.0 | ✅ | 新增報告格式 `--format owasp-llm`：<br>- 依 LLM01-LLM10 分類列出發現<br>- 含合規百分比與 remediation 優先順序<br>- 可匯出 PDF / HTML |

---

### 🏷️ Epic 6: Developer Experience & SAST Ergonomics

> **為什麼重要**: 安全工具如果產生過多誤判，最終會被團隊全面停用。目前已知當 GhostCheck 掃描其「自身原始碼」或「文件」中儲存的安全特徵碼時，會在 Pre-commit Hook 造成阻斷式誤判 (False Positives on Self)。需要有優雅的解決方案。

| # | Feature | 優先 | 版本 | 狀態 | 說明 |
|---|---------|------|------|------|------|
| E6-F1 | **Smart Pre-commit Exemption (Self-Scan Safe)** | P1 | v0.9.0 | ✅ | 實作智慧豁免機制以避免 SAST 掃描自身時引發誤報：<br>- 自動忽略 `ghostcheck` 自身安裝路徑或設定檔內的安全特徵碼。<br>- 支援 `.ghostcheckignore` 內明確標記 `inline-signature-bypass`。<br>- 即便命中規則，若偵測為「工具自身的展示/測試」，應降級為 INFO 而非 HIGH/CRITICAL。 |
| E6-F2 | **Cross-Platform Output Encoding Fallback** | P1 | v0.9.0 | ✅ | 提升控制台輸出的穩健度：<br>- 自動偵測終端機不支援 UTF-8 (如 Windows cp950) 時，自動降級/移除 Unicode Emoji 圖示。<br>- `--no-color` 之餘，新增 `--ascii-only` 模式。 |

---

### 🏷️ Epic 7: Next-Gen Agentic Security Extensions (v1.1.0+)

> **為什麼重要**: 隨著 Agent 逐漸獲得自主權（如 RAG、長時記憶、多模態運算），攻擊面將從單純的 Prompt 擴展到資料存取層與物理邊界。GhostCheck 需要超前部署這些防禦能力。

| # | Feature | 優先 | 版本 | 狀態 | 說明 |
|---|---------|------|------|------|------|
| E7-F1 | **RAG Data Poisoning Scanner** | P1 | v1.3.0 | ✅ | 掃描被作為 context 的文件/知識庫，偵測隱藏的 injection patterns 與 PyRIT 編碼混淆阻止透過檢索觸發攻擊 (`rag_memory_auditor.py`)。 |
| E7-F2 | **Agent Least Privilege Audit** | P0 | v1.1.0 | ✅ | 自動化審計 AI 專案中的 Token 權限範圍（GitHub/OpenAI/MCP），確保符合最小權限原則。 |
| E7-F3 | **Prompt Injection Honeypot** | P2 | v1.1.0 | ✅ | 自動在專案中生成偽造的敏感檔案，回傳誘標資訊以偵測不誠實或被操控的 Agent 行為 (`ghostcheck honeypot`)。 |
| E7-F4 | **Multi-modal Injection Detection** | P1 | v1.3.0 | ✅ | 針對 Vision-capable agents，進行二進位 Magic-Byte 偽裝校驗與 PNG/JPEG/SVG 隱寫提示注入偵測 (`multimodal_polyglot_scanner.py`)。 |
| E7-F5 | **Shadow AI Detection** | P1 | v1.1.0 | ✅ | 偵測專案原始碼中私自引入的未授權 AI SDK、Local LLM 配置或第三方 AI Plugin。 |
| E7-F6 | **LLM Cost/DoS Guard** | P1 | v1.1.0 | ✅ | 偵測可能導致 Agent 陷入無限循環、遞迴呼叫或過度消費 Token 的邏輯漏洞 (`killswitch.py`)。 |

---

### 🏷️ Epic 8: Advanced AI Resilience & Swarm Security (v1.2.0+)

> **為什麼重要**: 隨著 AI 進入多 Agent 協作 (Swarm) 與長時記憶 (Long-term Memory) 時代，攻擊將變得高度隱蔽且具備連鎖反應。GhostCheck 需要具備偵測「時間維度」與「集群拓撲」攻擊的能力。

| # | Feature | 優先 | 版本 | 狀態 | 說明 |
|---|---------|------|------|------|------|
| E8-F1 | **Memory Poisoning Audit** | P1 | v1.3.0 | ✅ | 掃描 Agent 的持久化記憶系統（`MEMORY.md` / JSON Profile），偵測潛伏中的惡意指令與編碼混淆 (`rag_memory_auditor.py`)。 |
| E8-F2 | **Swarm Cascading Risk Analysis** | P2 | v1.3.0 | 🟡 | 分析 Multi-agent 工作流中的通訊拓補，找出單點 Agent 被劫持後可能導致的級聯失效點。 |
| E8-F3 | **Lethal Trifecta Detector** | P0 | v1.1.0 | ✅ | 自動偵測「私有資料存取+不受信輸入+工具執行」的危險組合，強制調高安全等級與審核要求 (`trifecta.py`)。 |
| E8-F4 | **Tool Metadata Poisoning Linter** | P1 | v1.1.0 | ✅ | 深度掃描 MCP Server 或 Plugin 的 Metadata/Description，防止 Hidden Prompt 注入至 LLM 推理過程 (`mcp_scanner.py`)。 |
| E8-F5 | **Agentic Kill-Switch Compliance** | P0 | v1.1.0 | ✅ | 審核專案中是否實作了實體的斷路器機制（Token Cap/File Limit/Human-Confirm），防止 Autonomous 跑飛 (`killswitch.py`)。 |
| E8-F6 | **MCP Registry & Provenance Guard** | P2 | v1.3.0 | 🟡 | 建立 MCP Server 信任鏈驗證，檢查第三方工具的數位簽署、來源聲譽與已知惡意黑名單。 |

---

### 🏷️ Epic 9: AI Execution Sandbox Guard (AI 執行沙箱與環境防護)

> **為什麼重要**: 隨著 AI Agent 在自動化工作流中取得執行程式碼的權限，如果缺乏沙箱隔離，惡意 prompt injection 可能觸發靜默安裝惡意軟體或竊取環境變數。

| # | Feature | 優先 | 版本 | 狀態 | 說明 |
|---|---------|------|------|------|------|
| E9-F1 | **Silent Package Installation Detector** | P0 | v1.2.0 | ✅ | 偵測 AI Agent 是否在背景靜默執行套件安裝（如 `pip install` / `npm install` 且未鎖定版本），防範相依性劫持。 |
| E9-F2 | **LLM Egress Firewall Auditor** | P1 | v1.3.0 | ✅ | 審計專案容器 (`docker-compose.yml` / `devcontainer.json`) 是否啟用 `network_mode: host` 或缺乏出站隔離 (`env_egress_guard.py`)。 |
| E9-F3 | **Shadow AI Env Leakage Scanner** | P1 | v1.3.0 | ✅ | AST 掃描子程序呼叫是否未過濾環境變數，導致敏感的 LLM API Keys 在子程序中暴露給非特權指令 (`env_egress_guard.py`)。 |

---

### 🏷️ Epic 10: RAG & Knowledge Base Trust (檢索增強生成與知識庫安全)

> **為什麼重要**: RAG 系統會自動讀取外部文件作為上下文輸入。若文件遭到惡意毒化，將直接劫持模型行為。

| # | Feature | 優先 | 版本 | 狀態 | 說明 |
|---|---------|------|------|------|------|
| E10-F1 | **Vector DB Metadata Poisoning Auditor** | P1 | v1.3.0 | ✅ | 偵測匯入向量資料庫（Chroma, Pinecone, Qdrant, Weaviate）的 metadata 是否未經清理即帶入外部輸入 (`rag_memory_auditor.py`)。 |
| E10-F2 | **Context Inflation / Prompt Flooding Detector** | P0 | v1.2.0 | ✅ | 偵測利用重複大量垃圾字元意圖撐滿上下文視窗（Context Window），以使模型遺忘 System Prompt 的攻擊。 |

---

### 🏷️ Epic 11: Wave 2 Audit Remediation Backlog (v1.3.4–v1.3.5 全數完成)

> **來源**: 2026-11-26 全專案深度審查（Wave 1 已於 v1.3.3 修復；E11-F1/F2/F4 已於 v1.3.4 修復；E11-F3/F5/F6 已於 v1.3.5 全數結案）。

| # | Feature / Fix | 優先 | 目標版本 | 狀態 | 說明 |
|---|---|---|---|---|---|
| E11-F1 | **SilentInstaller 解析器與 AST 遞迴防禦重構** | P1 | v1.3.4 | ✅ | 消除整檔 `input(`/`confirm(` 繞過、`--user`/`--no-deps` 誤觸靜默旗標、`poetry add`/`npm install` 硬寫偏移切片錯位，並為 `PackageInstallVisitor._resolve_command` 加入循環/深度上限防 `RecursionError`。 |
| E11-F2 | **跨行/跨規則 `re.DOTALL` 正則重寫與 O(N²) 防護** | P1 | v1.3.4 | ✅ | 重寫 `CIAuditor`（`write-all`/`pull_request_target`）、`IaCScanner`（`kind: Secret` 跨 `---` 邊界）、`FirebaseRulesAuditor`（`!= null && == null` 誤報）與 `DockerRiskChecker`（多行 `ENV` 跨指令漏報），消除跨規則誤報與二次回溯。 |
| E11-F3 | **AISupplyChainScanner & EnvEgressGuard 規則補齊** | P1 | v1.3.5 | ✅ | 修復 `mcp_npm_package_unfixed` 結尾引號前瞻、多行 JSON 與內聯 `npx` 指令、消除 Dockerfile `FROM org/image` 誤報與 `github.com.evil.com` 繞過；接通 `EnvEgressGuard` Dockerfile Egress 分支、改為 Compose 服務級網路隔離檢查，並修復 Python `env={"PATH": os.environ[...]}` 白名單誤報與 2-hop alias。 |
| E11-F4 | **Multimodal SVG Fallback & DataExfiltration 精準化** | P1 | v1.3.4 | ✅ | 補齊 SVG `<text>`/`<tspan>` `child.tail` 掃描與 `<!ENTITY` fallback 繼承隱藏樣式；校準 `DataExfiltrationDetector` 字串字面量 `"metadata"`/`"password"`/`"token"` 誤報與 JS `writeFile` 大小寫比對。 |
| E11-F5 | **Config 覆寫語意、Cache 隔離與 Subcommand 一致性** | P1 | v1.3.5 | ✅ | 支援 TOML `enabled_checks` 覆寫預設檢查、補齊 `[tool.ghostcheck]` `timeout` 驗證；分離 `AIMarker` repo-level commit 掃描並修復去重壓縮；修復 `SeverityEngine` 快取命中遮罩熵降級與 `validate_secrets` 快取繞過；統一 `scan_*` 子命令套用安全二進位/錯誤保護、`EntropyScanner` 與精準 `ciauditor` 匹配。 |
| E11-F6 | **嚴重度對齊、CLI 細節與 AST 檢查器打磨** | P2 | v1.3.5 | ✅ | 將 `LethalTrifectaDetector` 的 `"WARNING"` 統一對齊為 `"MEDIUM"`；修正 `cli.py` `severity_threshold` 大小寫、裸 `ghostcheck baseline`、`baseline create` 自我清空、不存在路徑、無效 `--timeout`、硬寫 `💡` 與 `OWASPLLMReporter`/`SarifReporter`/`HTMLReporter`/`ConsoleReporter` 缺陷；支援 `AstSecretChecker` `.join()` 分隔符、`JavaASTScanner` `@Value` SpEL 豁免、`AgencyAuditor` Windows `.agent\rules\` 路徑正規化與 `EnvScanner` 獨立 `.gitignore` 檢查。 |

---

### 🏷️ Epic 12: v1.4.0 Architectural & Deep Checker Hardening (已於 v1.4.0 完成)

> **來源**: 2026-12-24 `v1.3.4` 全專案深度審查與 2027-01-02 可用性／精準度／效能全面審查，已於 `v1.4.0` 完成落地（僅原生 C 擴充 `tree-sitter` 評估保留為未來選配以維持極簡純 Python 安裝體驗）。

| # | Feature / Improvement | 優先 | 目標版本 | 狀態 | 說明 |
|---|---|---|---|---|---|
| E12-F1 | **Plugin 預讀內容傳遞架構與 O(log N) 行號映射** | P1 | v1.4.0 | ✅ | 建立 `src/ghostcheck/utils.py`（`LineIndex`、`file_content_context`、`read_file_text`、`strip_comments_preserving_strings`），全面接入 30+ 文字檢查器消除重複磁碟 I/O 並還原 AC-S8 10,000 字元截斷防禦，以 O(log L) `bisect_left` 取代 O(N×M) 行號計數。 |
| E12-F2 | **Per-Project LRU 快取與靜態 Plugin 元資料註冊** | P1 | v1.4.0 | ✅ | 將結果快取改為 `~/.ghostcheck/cache/projects/<hash>.json` 跨專案隔離與 `MAX_CACHE_ENTRIES = 2000` LRU 上限；`PluginManager` 改用靜態 `plugin_name` 與 `load_scanners()`/`load_reporters()` 分流；`PluginLoader` 補齊 `inspect.isabstract` 與單檔多插件；清理 `scanner.py` 未使用 import 並導入 `esprima`/`requests` PEP 562 延遲載入。 |
| E12-F3 | **AI 語境閘道、RAG 長行掃描與 Prompt 模板精準化** | P1 | v1.4.0 | ✅ | 導入 `LethalTrifectaDetector` 非 AI 檔案 INFO 閘道、`KillSwitchAuditor` 串流哨兵與 JS 非 LLM `.invoke` 過濾、`RagMemoryAuditor` 限定 `chromadb.HttpClient` 與 >10KB `.jsonl` 分段掃描、`PromptTemplateScanner` 排除 JSON `{"role": ...}` 誤報與防禦性越獄語句（`tree-sitter` 選配解析器保留至未來版本以維持純 Python 輕量依賴）。 |
| E12-F4 | **次要檢查器深層打磨** | P2 | v1.4.0 | ✅ | 完成 `APILinter`/`LogicAuditor` 字串感知註解剝除與 `\b` 精準化、`DockerRiskChecker` 多階段最終 `USER` 與 `compose.yml` `user: root`、`MobileConfigAuditor` XML 註解剝除與精確檔名、`TamperAuditor` 壓縮檔/文件豁免與 `\brem\b`、`EntropyScanner` `go.sum` 與 `endswith`、`HallucinationChecker` `Cargo.toml` 串接、`VulnScanner` OSV CVSS 動態嚴重度與行號、`ShadowAIDetector` `google.cloud`/JSONC/偏移修復、`DataExfiltrationDetector` `@functools.lru_cache`/`box-shadow.css` 修復、`MultimodalPolyglotScanner` `opacity="0.5"`/>2MB 尾端/UTF-16 EXIF、`JsAstSecretChecker` 預編譯/template expression/跳過 `.json`、`AgencyAuditor` CI `sudo` 範圍限定。 |
| E12-F5 | **CI 跨平台矩陣與開發者上手體驗升級** | P2 | v1.4.0 | ✅ | 於 `.github/workflows/ci.yml` 擴充 `windows-latest` 與 Python `3.14` 測試矩陣；新增 `ghostcheck demo`、`--no-cache`、0 檔掃描警示與明確 `PASS`/`FAIL` Verdict，並同步更新中英文 README 一鍵 `uvx`/`pipx` 快速上手指南。 |

---

## 版本規劃 (AI-Era Features 歸屬)

### v0.8.0 — AI Agent Security Foundation ⭐

> **主題**: 讓 GhostCheck 成為第一個能掃描 MCP 設定和 Agent Rules 安全性的開源工具。

| 歸屬 | 功能 |
|------|------|
| E1-F1 | MCP Server Config Auditor |
| E1-F2 | MCP Tool Poisoning Detector |
| E2-F1 | Agent Rules Injection Scanner (強化版) |
| E2-F2 | Multi-Format Rules Support |
| E3-F1 | AI Dependency Manifest Scanner |
| E4-F1 | Excessive Agency Detector |
| E5-F1~F5 | OWASP LLM Top 10 Mapping (整合層) |
| (Roadmap) | Entropy-based Secret Detection |
| (Roadmap) | CVE Vulnerability Scanner |
| (Roadmap) | Mobile Config Audit |

### v0.9.0 — Deep AI Awareness

| 歸屬 | 功能 |
|------|------|
| E1-F3 | MCP Permission Boundary Checker |
| E3-F2 | Prompt Template Injection Scanner |
| E4-F2 | AI-Generated Code Marker |
| E4-F3 | Data Exfiltration via AI Channel |
| E5-F6 | OWASP LLM Compliance Report |
| E6-F1 | Smart Pre-commit Exemption (Self-Scan Safe) |
| E6-F2 | Cross-Platform Output Encoding Fallback |
| (Roadmap) | Go/Java AST, Dart AST, Watch Mode |

### v1.0.0 — Universal AI-Era Scanner

| 歸屬 | 功能 |
|------|------|
| E1-F4 | MCP Rug Pull Detection |
| E2-F3 | Cross-File Influence Analysis |
| E3-F3 | Model Provenance Checker |
| E4-F4 | Human-in-the-Loop Verification |
| (Roadmap) | Framework Presets, PyPI Publish, Docs |

### v1.1.0+ — Next-Gen Agentic Resilience

| 歸屬 | 功能 |
|------|------|
| E7-F1 | RAG Data Poisoning Scanner |
| E7-F2 | Agent Least Privilege Audit |
| E7-F5 | Shadow AI Detection |
| E7-F3 | Prompt Injection Honeypot |
| E7-F4 | Multi-modal Injection Detection |
| E7-F6 | LLM Cost/DoS Guard |

### v1.2.0+ — Swarm Intelligence & Memory Safety

| 歸屬 | 功能 |
|------|------|
| E8-F1 | Memory Poisoning Audit |
| E8-F3 | Lethal Trifecta Detector |
| E8-F4 | Tool Metadata Poisoning Linter |
| E8-F2 | Swarm Cascading Risk Analysis |
| E8-F5 | Agentic Kill-Switch Compliance |
| E8-F6 | MCP Registry & Provenance Guard |
| E9-F1 | Silent Package Installation Detector |
| E9-F2 | LLM Egress Firewall Auditor |
| E9-F3 | Shadow AI Env Leakage Scanner |
| E10-F1 | Vector DB Metadata Poisoning Auditor |
| E10-F2 | Context Inflation / Prompt Flooding Detector |

---

## 競品分析

| 能力 | GhostCheck | Snyk | Semgrep | Trivy | Gitleaks |
|------|-----------|------|---------|-------|----------|
| Secret 掃描 | ✅ | ✅ | ✅ | ✅ | ✅ |
| CVE 偵測 | ✅ | ✅ | ❌ | ✅ | ❌ |
| IaC 掃描 | ✅ | ✅ | ✅ | ✅ | ❌ |
| **AI 幻覺套件** | ✅ | ❌ | ❌ | ❌ | ❌ |
| **Agent Rules Audit** | ✅ | ❌ | ❌ | ❌ | ❌ |
| **MCP Security** | ✅ | ❌ | ❌ | ❌ | ❌ |
| **OWASP LLM Top 10** | ✅ | ❌ | ❌ | ❌ | ❌ |
| **Prompt Injection Detection** | ✅ | ❌ | ❌ | ❌ | ❌ |
| Docker 掃描 | ✅ | ✅ | ❌ | ✅ | ❌ |
| CI/CD Audit | ✅ | ❌ | ❌ | ❌ | ❌ |
| 免費開源 | ✅ | 部分 | 部分 | ✅ | ✅ |

---

## 更新紀錄

| 日期 | 變更 |
|------|------|
| 2026-04-09 | 初版建立，新增 Epic 1-5 (AI-Era Security Features) |
| 2026-04-13 | 擴展 Epic 7 (Agentic Security) 與 Epic 8 (Advanced Resilience), 新增 v1.1.0-v1.2.0 規劃 |
| 2026-06-03 | 擴展 Epic 9 (AI Execution Sandbox Guard) 與 Epic 10 (RAG & Knowledge Base Trust)，新增相關規劃。 |
| 2026-10-16 | 完成 v1.2.11 全方位審計修復，同步已實作功能狀態 (E7-F3, E7-F6, E8-F4, E8-F5) 與競品矩陣。 |
| 2026-10-19 | 完成 v1.2.12 DX、穩定性與誤報大掃除 (快取投毒修復、crates 支援、OSV TTL 快取、--fail-on HIGH 預設、--compact 輸出、disabled_rules 與精準誤報校準)。 |
| 2026-10-19 | 完成 v1.2.13 實用主義 DX、離線熔斷器與零膨脹打磨 (Hallucination & VulnScanner 離線熔斷器、APILinter/EntropyScanner 務實誤報修剪、-q/--quiet 安靜模式，408 tests 100% 通過)。 |
| 2026-10-21 | 完成 v1.2.14 Skill Frontmatter 對齊、Proxy Opener Reset 與 CI 韌性強化 (修復 .agents/skills Frontmatter、urllib opener 洩漏重設、409 tests 100% 通過)。 |
| 2026-10-25 | 完成 v1.2.15 Tenth-Man 深度審計與並行加固 (結果快取隔離、Baseline 自動偵測與忽略對齊、init --hook / honeypot --clean CLI 旗標補齊、exclude_patterns 與 .env 保留、CLI 路徑設定解析、多執行緒檢查器鎖定與原子快取寫入、Windows 大小寫安全忽略匹配、Preset 模組補齊與 SecretValidator 顯式啟用，417 tests 100% 通過)。 |
| 2026-10-30 | 完成 v1.3.0 Purple Shield & Agentic Boundary Guard (新增 RagMemoryAuditor、MultimodalPolyglotScanner、EnvEgressGuard 三大防禦檢查器，涵蓋 E7-F1、E7-F4、E8-F1、E9-F2、E9-F3、E10-F1，支援二進位穿透掃描與 OWASP LLM 映射，449 tests 100% 通過)。 |
| 2026-11-10 | 完成 v1.3.1 核心引擎串接對齊、誤報掃除與並行加固 (CIAuditor/SilentInstaller/AgencyAuditor 模組串接修復、DataExfiltrationDetector max_tokens 誤報消除、MCPAuditor 官方 registry 與 BOM 支援、EnvEgressGuard Compose 服務層級作用域隔離、RagMemoryAuditor 防禦前綴順序驗證、VulnScanner requirements 解析與 4xx 熔斷隔離、CLI 空參數自動掃描專案根目錄，469 tests 100% 通過)。 |
| 2026-11-19 | 完成 v1.3.2 SecretScanner 深度強化 (Anthropic `sk-ant-api03-...` / OpenAI `sk-proj-...` 格式支援與 `(?!ant-)` 負向前瞻去重、同行多密鑰 `finditer()` 掃描與全行兄弟密鑰安全遮罩、`_get_secret_value_part` 保留 `://` URI 與最早分隔符解析根治 Base64 `=` 明文外洩與碰撞、熱路徑死碼移除與模組層正則預編譯，479 tests 100% 通過)。 |
| 2026-11-26 | 完成 v1.3.3 第一波安全強化與核心審計修復 (全管線剝除 `_raw_value` 根治 JSON/Baseline/Cache 明文外洩、GPA-06 與 AST/Cache 命中遮罩加固、`HTMLReporter` XSS 跳脫與 `SarifReporter` `startLine >= 1`/`rule_name` 合規、`SecretValidator` 串接與跨供應商隔離、`PluginLoader` 命名空間與 `project_root` 隔離、`HallucinationChecker` 實例 Opener 與 `upload_time: None` 防護、`GitDiffScanner`/`AIMarker` 子目錄劫持阻斷與 `timeout=15`、`Scanner` `config` 注入與完整行 `ghostcheck-ignore`、`MCPAuditor`/`EnvScanner`/`PrivilegeAuditor`/`RagMemoryAuditor`/`IaCScanner`/`ContextAuditor` 高衝擊誤報與死碼修復，516 tests 100% 通過)；其餘第二波項目已登錄至 Epic 11 (v1.3.4)。 |
| 2026-12-13 | 完成 v1.3.4 第二波審計修復 (E11-F1 `SilentInstaller` 10 行鄰近 HITL/長旗標防誤報/精確動作切片/AST 循環與深度上限、E11-F2 `CIAuditor`/`IaCScanner`/`FirebaseRulesAuditor`/`DockerRiskChecker` O(N) 線性區塊與語句重寫、E11-F4 `MultimodalPolyglotScanner` `child.tail`/`<tspan>` 拆字與 `tag_counts` 攤銷 O(N) fallback 堆疊及 `DataExfiltrationDetector` 字串字面量/URL 主機 SSRF/JS `writeFile` 大小寫修復，623 tests 100% 通過)；其餘 E11-F3/F5/F6 順延至 v1.3.5。 |
| 2026-12-24 | 完成 v1.3.5 全專案深度審查修復與 Epic 11 結案 (完成 E11-F3/F5/F6：`AISupplyChainScanner` 多行 JSON/Dockerfile/網域繞過、`EnvEgressGuard` Dockerfile 串接與 Compose 服務級隔離、`GhostCheckConfig` `enabled_checks` 覆寫與 `[tool.ghostcheck]` `timeout` 驗證、`AIMarker` repo-level 隔離與去重、CLI `baseline create` 防自清/不存在路徑/裸 `baseline`/大小寫/Reporter 全面修復；並同步根治 `SeverityEngine` 快取遮罩熵降級、`ContextAuditor` `.rules` 繞過、`EnvScanner` `.gitignore`、`IaC`/`CI` 明文外洩、`ShadowAIDetector` 反轉 allowlist 與 `localhost` 誤報、`SecretValidator` 跨供應商隔離、OWASP `LLM09`/密鑰/權限映射、`MultimodalPolyglotScanner` 偽造尾端繞過與 SVG fallback 加速、以及 `ContextInflation`/`DataExfil`/`SilentInstaller`/`MCP`/`Privilege`/`Firebase`/`AgentRules`/`KillSwitch`/`Hallucination`/`Vuln`/`GitDiff` 等高衝擊安全修復)；並將跨架構重構與次要檢查器改善正式登錄至 Epic 12 (`E12-F1`~`E12-F5`)。 |
| 2027-01-02 | 完成 v1.4.0 下載即用極速體驗、引擎架構加速與 Epic 12 全面精準度強化 (完成 E12-F1~E12-F5：新增 `ghostcheck demo`、`--no-cache`、0 檔掃描警示與明確 `PASS`/`FAIL` Verdict、`src/ghostcheck/utils.py` 預讀內容傳遞與 O(log L) `LineIndex`、Per-Project LRU 快取、靜態 `plugin_name` 註冊、`esprima`/`requests` PEP 562 延遲載入、跨檢查器密鑰/熵去重、15+ 核心與 AI 檢查器真實專案誤報大掃除及 Windows/Python 3.14 CI 矩陣，703 tests 100% 通過)。 |
