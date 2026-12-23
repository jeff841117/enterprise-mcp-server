# Enterprise Multi-Source MCP Server

一個以官方 `mcp` Python SDK（2.4，`MCPServer`）實作的企業級 MCP Server。把三個格式完全不同的資料源（Issue Tracker、Knowledge Base、Operational DB）包成六支強型別的 MCP 工具，重點放在真實企業環境的四件事：

| 能力 | 怎麼強制 | 怎麼證明 |
|---|---|---|
| **異質資料源整合** | 每個 Adapter 把來源原生格式（Jira JSON、Notion blocks、SQL rows）轉成同一種 `ContextItem` | 用同一個訂單編號搜尋，三邊同時命中並合併排序 |
| **故障隔離** | 每個來源各自 `asyncio.wait_for`，再 `asyncio.gather(return_exceptions=True)` | 某個來源延遲 10 秒，整體回應仍約 2.01 秒，其他來源照常回傳 |
| **最小權限（RBAC）** | 唯一執行點：覆寫 `MCPServer.call_tool`，在 SDK 驗證參數**之前**檢查身分與權限 | 越權、偽造角色、未知 actor 全部被擋並留下紀錄 |
| **不可竄改的稽核** | 資料庫觸發器 + 只有 append 的 API + SHA-256 雜湊鏈 + 稽核庫壞掉時寫入 fail-closed | 竄改或刪除中間某筆會被 `verify_chain` 指出 |

> 所有數字都來自這個 repo 的實際執行結果，見 [實測數據](#實測數據)。

---

## 目錄

- [架構總覽](#架構總覽)
- [快速啟動](#快速啟動)
- [六支 MCP 工具](#六支-mcp-工具)
- [故障注入與降級展示](#故障注入與降級展示)
- [安全與稽核機制](#安全與稽核機制)
- [實測數據](#實測數據)
- [設計取捨與已知限制](#設計取捨與已知限制)
- [專案結構](#專案結構)

---

## 架構總覽

```
MCP Client（Claude Desktop / MCP Inspector / 任何 MCP client）
   │  tools/call {name, arguments{actor_id, role, ...}}
   ▼
SecureMCPServer.call_tool  ◄── 唯一執行點（在 SDK 驗證參數之前）
   │ 1. 查政策表 TOOL_POLICIES          沒登記 → 拒絕（fail-closed）
   │ 2. 身分：actor 名冊 + 角色上限       未知 actor / 無效 role / 提權 → PERMISSION_DENIED
   │ 3. 權限：role 是否有這支工具需要的權限  不足 → PERMISSION_DENIED（列出缺少的權限）
   │ 4. 寫入工具：稽核庫寫得進去嗎？        不行 → AUDIT_UNAVAILABLE，不執行
   │ 5. 執行（寫入有時限）               參數錯誤 / 例外 / 逾時 → 結構化失敗回應
   │ 6. 寫稽核：SUCCESS / FAILED / DENIED + latency_ms
   ▼
tools/*  ──►  services/context_search.py（並發扇出 + 每源 timeout）或單一 Adapter
   ▼
Adapter：來源原生格式 → ContextItem；HTTP 狀態碼 / SQLSTATE → AdapterError
   ▼
假的上游 client（transport 層）◄── FaultInjector：429 / timeout / 503 / flaky / latency
   ▼
Jira 形狀的工單 · Notion 形狀的頁面 · SQLite / PostgreSQL 營運庫

稽核：AuditLogger ──► 獨立的稽核庫（不同連線字串、不同資料庫帳號）
```

### 三個關鍵設計

**1. RBAC 與稽核統一在 `MCPServer.call_tool` 攔截**

SDK 的 `tools/call` handler 每次都呼叫 `self.call_tool(name, arguments, context)`，參數驗證發生在 `super().call_tool` 裡面。覆寫這個方法得到三個好處：

- **一個執行點**：新增工具忘了設定權限也不會漏，沒登記在政策表的工具一律拒絕；伺服器啟動時還會比對「註冊的工具」與「政策表」，不一致就拒絕啟動。
- **授權先於參數驗證**：亂填的 `role`、不存在的 `actor_id` 也會被攔下並寫入稽核。
- **回傳型別完全對齊 SDK**：失敗時回 `CallToolResult(is_error=True)`，`structured_content` 是該工具 output schema 的失敗形狀。SDK 的 client 不會替 `is_error` 的結果驗證 schema，所以測試用 jsonschema 對照每支工具公告的 schema，另有 stdio 與 streamable-http 子程序測試走真正的傳輸。

handler 不信任參數裡的 `actor_id` / `role`（那只是「聲稱」），已驗證的身分與有效權限一律從 `current_scope()` 取得。

**2. 營運庫與稽核庫分離**

兩個連線字串（`EMCP_OPS_DATABASE_URL` / `EMCP_AUDIT_DATABASE_URL`）。PostgreSQL 模式下再分兩組帳號：`emcp_owner` 建表與觸發器，伺服器用的 `emcp_app` 對 `audit_logs` 只有 `SELECT` / `INSERT`，而且不是 owner，刪不掉觸發器。營運庫出事或被誤改，不會波及稽核紀錄。

**3. 三源異質 Adapter**

每個來源分兩層：**client** 說來源的「方言」，**adapter** 負責正規化與錯誤翻譯。換成真的 GitHub / Jira / Notion 時，只要把假 client 換成 httpx client，正規化與錯誤對照都不用動。

| 來源 | 原生格式（刻意保留差異） | 正規化 |
|---|---|---|
| Issue Tracker | Jira REST v2：`fields.summary`、`priority.name`（五級）、日期 `2026-11-27T15:12:00.000+0000` | 優先度 `Highest` → `critical`；日期轉 UTC |
| Knowledge Base | Notion：標題在 `properties.title.title[*].plain_text`，內文要另外抓 blocks（`rich_text` 陣列），日期 `...000Z` | blocks → markdown |
| Operational DB | SQLAlchemy async（SQLite / PostgreSQL），只接受結構化篩選，**不接受任意 SQL** | rows → `Customer` / `Order`；依權限遮罩 email |

三個來源的 `score` 都由同一套比對邏輯算出（0..1），所以能直接合併排序。中文沒有空白可以斷詞，連續的漢字切成相鄰二字詞比對（`退款政策` → `退款`、`款政`、`政策`）；英文與業務代碼維持整個詞。

---

## 快速啟動

需求：Python 3.11+（本 repo 在 3.13 上開發與測試）。Docker 只有 PostgreSQL 模式需要。

### 本地模式（SQLite，零設定）

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1   macOS / Linux: source .venv/bin/activate
pip install -e ".[dev]"

pytest                                   # 完整測試（PostgreSQL 測試在沒有資料庫時會跳過）

python -m enterprise_mcp                 # stdio：給 Claude Desktop、MCP Inspector 等 client 啟動
python -m enterprise_mcp --transport streamable-http --port 8000   # http://127.0.0.1:8000/mcp
```

第一次啟動會在 `./data/` 建立 `ops.db` 與 `audit.db`，並灌入假資料。也可以先單獨執行 `python -m enterprise_mcp migrate` 建表。

**不需要任何 MCP client 的示範**：下面這支腳本會啟動真正的伺服器（stdio 子程序）、注入故障、呼叫 `search_enterprise_context` 並印出回應。資料放在暫存資料夾，結束後刪除。

```bash
python scripts/demo_search.py "Northwind Logistics"
python scripts/demo_search.py "Northwind Logistics" --fault knowledge_base=timeout:delay=10
python scripts/demo_search.py ORD-1001 --role admin --fault issue_tracker=rate_limit:retry_after=30
```

**接到 Claude Desktop**（`claude_desktop_config.json` 設定範例，路徑換成你的；這個 client 設定沒有在本 repo 的環境實測）：

```json
{
  "mcpServers": {
    "enterprise-mcp": {
      "command": "/path/to/enterprise-mcp-server/.venv/bin/python",
      "args": ["-m", "enterprise_mcp"],
      "env": { "EMCP_FAULT_KNOWLEDGE_BASE": "none" }
    }
  }
}
```

可以用的身分（`src/enterprise_mcp/seed/actors.json`）：`u-viewer-01`（viewer）、`u-operator-01`（operator）、`u-admin-01`（admin）、`svc-triage-bot`（operator）。

### PostgreSQL 模式（Docker）

```bash
docker compose up -d postgres            # PostgreSQL 17，主機埠 55432；init.sql 建立兩個資料庫與兩組帳號

# 伺服器用最小權限的 emcp_app 連線；建表用 emcp_owner（PowerShell 用 $env:NAME = "..."）
export EMCP_OPS_DATABASE_URL=postgresql+asyncpg://emcp_app:emcp_app@localhost:55432/emcp_ops
export EMCP_AUDIT_DATABASE_URL=postgresql+asyncpg://emcp_app:emcp_app@localhost:55432/emcp_audit
export EMCP_OPS_MIGRATION_URL=postgresql+asyncpg://emcp_owner:emcp_owner@localhost:55432/emcp_ops
export EMCP_AUDIT_MIGRATION_URL=postgresql+asyncpg://emcp_owner:emcp_owner@localhost:55432/emcp_audit

python -m enterprise_mcp migrate         # 用 owner 帳號建表與觸發器（啟動時有設定 migration URL 也會自動做）
python -m enterprise_mcp

EMCP_TEST_POSTGRES=localhost:55432 pytest -m postgres -v   # 觸發器、最小權限、advisory lock、端到端
docker compose down -v                   # 清掉資料
```

所有設定見 [`.env.example`](.env.example)（前綴 `EMCP_`，也可以放在 `.env`）。

---

## 六支 MCP 工具

每支工具都要帶 `actor_id` 與 `role`。回應共用同一個外殼：`request_id`、`tool_name`、`status`（`ok` / `partial_degraded` / `failed`）、`error`、`elapsed_ms`；`status == "failed"` 若且唯若 `error` 有值（由 Pydantic validator 強制）。

| 工具 | 需要的權限 | viewer | operator | admin | 稽核 |
|---|---|:-:|:-:|:-:|---|
| `search_enterprise_context` | 依 `sources` 推導各來源的 `*:read` | ✓ | ✓ | ✓ | 被拒絕時 |
| `query_operational_db` | `ops:read` | ✓ | ✓ | ✓ | 被拒絕時 |
| `create_issue` | `issues:write` | | ✓ | ✓ | 每次 |
| `update_kb_page` | `kb:write` | | ✓ | ✓ | 每次 |
| `update_order_status` | `ops:write` | | | ✓ | 每次 |
| `get_audit_logs` | `audit:read` | | | ✓ | 每次（誰看過稽核紀錄也留痕） |

- `update_order_status` 只接受合法的狀態轉換（pending→paid/cancelled、paid→shipped/cancelled/refunded、shipped→delivered、delivered→refunded），其餘回 `CONFLICT` 且不寫入；支援 `expected_current_status` 樂觀鎖，並發改同一張訂單時只有一個會成功。
- `update_kb_page` 支援 `replace` / `append` 與 `expected_version` 樂觀鎖。
- `query_operational_db` 只有白名單欄位的結構化篩選、參數綁定、筆數上限。
- 工具帶 MCP `ToolAnnotations`：三支讀取工具 `readOnlyHint`；`update_kb_page`、`update_order_status` 標 `destructiveHint`。

---

## 故障注入與降級展示

### 用環境變數注入（每個來源一個）

```bash
EMCP_FAULT_ISSUE_TRACKER=rate_limit:retry_after=30   # HTTP 429 + Retry-After
EMCP_FAULT_KNOWLEDGE_BASE=timeout:delay=10           # 卡住 10 秒（被每源 timeout 切掉）
EMCP_FAULT_OPERATIONAL_DB=unavailable                # 503 / 資料庫連線中斷
```

| 模式 | 參數（預設值） | HTTP 型來源（Jira / Notion） | Operational DB |
|---|---|---|---|
| `none` | | 正常 | 正常 |
| `rate_limit` | `retry_after`=30 | 429 + `Retry-After` | SQLSTATE 53300 too many connections |
| `timeout` | `delay`=30 秒 | 卡住 `delay` 秒（可被取消） | 同左 |
| `unavailable` | | 503 | SQLSTATE 08006 connection failure |
| `flaky` | `p`=0.5、`seed` | 以機率 `p` 回 503（給 `seed` 可重現） | 同左 |
| `latency` | `ms` | 延遲後正常回應 | 同左 |

共通參數 `ops=read|write` 可以只注入讀取或寫入。格式寫錯時伺服器直接拒絕啟動，不會默默不注入。

注入點在每個來源的傳輸層，故障會先變成該來源**原生**的失敗（HTTP 狀態碼、帶 SQLSTATE 的驅動程式例外），再走過 Adapter 真正的錯誤翻譯；測試會檢查例外的 `__cause__` 鏈，證明走的是這條路。測試裡不用環境變數，而是 `container.faults.override(SourceName.KNOWLEDGE_BASE, FaultSpec.parse("timeout"))`：故障狀態屬於每個 container 的 `FaultInjector`，沒有全域狀態，離開 `with` 一定還原（包含例外）。

### 真實的 `partial_degraded` 回應

以下是這個指令的**完整、未刪節**輸出（Knowledge Base 卡 10 秒、Issue Tracker 回 429，Operational DB 正常；viewer 身分，所以 email 被遮罩）：

```bash
python scripts/demo_search.py "Northwind Logistics" \
  --fault knowledge_base=timeout:delay=10 --fault issue_tracker=rate_limit:retry_after=30
# elapsed 2.09s  is_error=False
```

```json
{
  "request_id": "req_18fe980d5d83448da18b479639528508",
  "tool_name": "search_enterprise_context",
  "status": "partial_degraded",
  "error": null,
  "elapsed_ms": 2003,
  "query": "Northwind Logistics",
  "sources_requested": [
    "issue_tracker",
    "knowledge_base",
    "operational_db"
  ],
  "results": [
    {
      "source": "operational_db",
      "source_ref": "CUST-1001",
      "title": "Northwind Logistics (CUST-1001)",
      "snippet": "enterprise customer in APAC; contact b***@northwind-logistics.example",
      "url": "https://ops.example.test/customers/CUST-1001",
      "score": 1.0,
      "updated_at": "2024-03-04T02:00:00Z",
      "attributes": {
        "kind": "customer",
        "customer_id": "CUST-1001",
        "tier": "enterprise",
        "region": "APAC",
        "email": "b***@northwind-logistics.example",
        "email_masked": true
      }
    },
    {
      "source": "operational_db",
      "source_ref": "ORD-1003",
      "title": "Order ORD-1003 - Northwind Logistics",
      "snippet": "pending, 980.00 USD, customer Northwind Logistics (CUST-1001)",
      "url": "https://ops.example.test/orders/ORD-1003",
      "score": 0.8,
      "updated_at": "2026-12-15T06:00:00Z",
      "attributes": {
        "kind": "order",
        "order_id": "ORD-1003",
        "customer_id": "CUST-1001",
        "status": "pending",
        "total_amount": "980.00",
        "currency": "USD"
      }
    },
    {
      "source": "operational_db",
      "source_ref": "ORD-1001",
      "title": "Order ORD-1001 - Northwind Logistics",
      "snippet": "paid, 12480.00 USD, customer Northwind Logistics (CUST-1001)",
      "url": "https://ops.example.test/orders/ORD-1001",
      "score": 0.8,
      "updated_at": "2026-11-27T14:05:00Z",
      "attributes": {
        "kind": "order",
        "order_id": "ORD-1001",
        "customer_id": "CUST-1001",
        "status": "paid",
        "total_amount": "12480.00",
        "currency": "USD"
      }
    }
  ],
  "degraded_sources": [
    {
      "source": "issue_tracker",
      "error_code": "RATE_LIMITED",
      "retry_after_sec": 30.0,
      "message": "rate limited (HTTP 429): Rate limit exceeded.",
      "elapsed_ms": 0
    },
    {
      "source": "knowledge_base",
      "error_code": "TIMEOUT",
      "retry_after_sec": null,
      "message": "no response within 2s; the request was cancelled",
      "elapsed_ms": 2003
    }
  ],
  "source_stats": [
    {
      "source": "issue_tracker",
      "ok": false,
      "item_count": 0,
      "elapsed_ms": 0
    },
    {
      "source": "knowledge_base",
      "ok": false,
      "item_count": 0,
      "elapsed_ms": 2003
    },
    {
      "source": "operational_db",
      "ok": true,
      "item_count": 3,
      "elapsed_ms": 3
    }
  ]
}
```

讀這份回應：

- `status` 是 `partial_degraded`，`is_error=false`：部分來源失敗不算整支工具失敗，正常來源的結果照常回傳。
- `degraded_sources` 給每個失敗來源明確的 `error_code`；`RATE_LIMITED` 帶 `retry_after_sec`（來自上游的 `Retry-After`），呼叫的 agent 可以照著等。
- `source_stats` 顯示 Knowledge Base 在 **2003 ms** 被它自己的 2 秒時限切掉，Operational DB 只花 **3 ms**：慢的來源沒有拖累其他來源。
- 請求的來源全部失敗時 `status` 是 `failed`、`is_error=true`，並帶 `error`（失敗類型一致時沿用該類型，否則 `UNAVAILABLE`；`retry_after_sec` 取最大值）。

### 三邊都健康時：跨源合併排序

`python scripts/demo_search.py ORD-1001` 的 `results`（節錄 `score` / `source` / `source_ref`）：

| score | source | source_ref | title |
|---:|---|---|---|
| 1.00 | issue_tracker | OPS-1024 | ORD-1001 double-charged after refund webhook retry |
| 1.00 | operational_db | ORD-1001 | Order ORD-1001 - Northwind Logistics |
| 0.60 | knowledge_base | c47d9e21-… | Account notes: Northwind Logistics |
| 0.60 | issue_tracker | SUP-311 | Northwind Logistics requests SLA credit after duplicate charge |
| 0.60 | knowledge_base | 5f1c2a9e-… | Postmortem: INC-2026-118 duplicate charges from refund webhook retries |

假資料刻意讓三個來源互相關聯：同一個事故（`INC-2026-118`）、同一個客戶（Northwind Logistics / `CUST-1001`）、同一張訂單（`ORD-1001`）。

---

## 安全與稽核機制

### RBAC：權限矩陣、Actor 名冊、降權

- 權限矩陣在 `security/rbac.py`（`ROLE_PERMISSIONS`、`TOOL_POLICIES`），是整個系統唯一的授權事實來源。
- **呼叫端傳的 `role` 只是「聲稱」**：必須不高於名冊（`seed/actors.json` 或 `EMCP_ACTORS_FILE`）上該 actor 的上限。admin 可以降權成 operator 或 viewer 使用，此時只拿到較低角色的權限（包括看不到完整 email）。
- 拒絕回 `PERMISSION_DENIED`，並附上 `reason`（`INSUFFICIENT_PERMISSIONS` / `ROLE_NOT_GRANTED` / `UNKNOWN_ACTOR` / `INVALID_ROLE` / `NO_POLICY`）、`required_permissions`、`missing_permissions`。
- **所有越權嘗試都寫入稽核**，不論工具是讀還是寫。

### Fail-Closed

- 寫入工具執行前先確認稽核庫「寫得進去」：真的試寫一列再回復（不留下資料、不消耗流水號），所以唯讀的資料庫、沒有 INSERT 權限的帳號、拿不到寫鎖都會被擋下。不行就回 `AUDIT_UNAVAILABLE`，**不執行**。沒有紀錄，就不准寫。
- 稽核庫在啟動時就壞掉，伺服器仍會啟動：讀取工具照常服務，寫入工具一律拒絕。
- 寫入後才寫稽核失敗的極小時間窗：紀錄（已遮罩）寫到本地 spool 檔並發 CRITICAL log，不吞掉。

### 防竄改：三層

1. **資料庫觸發器**：`UPDATE` / `DELETE` 一律中止（PostgreSQL 另含 `TRUNCATE`）。
2. **應用層**：`AuditLogger` 只有 `append` / `query` / `verify_chain`，沒有修改或刪除的方法。
3. **雜湊鏈**：`row_hash = sha256(prev_hash + canonical_json(欄位))`。繞過觸發器改資料或刪掉中間某筆，`verify_chain` 會回報 `first_broken_seq`。寫入時「讀最後一筆雜湊 → 算新雜湊 → INSERT」在同一個交易內，並且串行：同程序用 `asyncio.Lock`，跨程序用 SQLite `BEGIN IMMEDIATE` / PostgreSQL `pg_advisory_xact_lock`。

`audit_logs` 欄位：`seq`、`audit_id`、`timestamp_utc`、`request_id`、`actor_id`、`role`（聲稱的原字串）、`tool_name`、`target_source`、`sanitized_payload`、`outcome`（`SUCCESS` / `DENIED` / `FAILED`）、`error_code`、`latency_ms`、`prev_hash`、`row_hash`。

### 遮罩

- **稽核 payload**：`actor_id` / `role` 有獨立欄位、不進 payload；敏感鍵名（`password`、`token`、`api_key`、`authorization`、`ssn`、`cvv`…，認得 camelCase / kebab-case）→ `[REDACTED]`；內嵌在一般文字裡的金鑰（`sk-…`、JWT、`Bearer …`、PEM 私鑰）→ `[REDACTED]`；文字中的 email → `j***@example.com`、13–19 位卡號 → `****1111`；超過 256 字的長文只存長度與 sha256。
- **客戶 email（欄位層級權限）**：只有持有 `ops:read_pii` 的 admin 看得到完整 email；viewer、operator、降權使用的 admin 在 `search_enterprise_context` 與 `query_operational_db` 都只看到遮罩後的版本（連 snippet 裡也不會出現）。
- 錯誤訊息不外洩：參數錯誤只回欄位與錯誤類型、不回傳入的值；handler 例外一律回 `internal error`，細節只進 log。

---

## 實測數據

環境：Windows 10、Python 3.13、SQLite（aiosqlite）、`mcp` 2.4.0。

### 測試

```
pytest（SQLite）                       →  282 passed, 10 skipped
EMCP_TEST_POSTGRES=… pytest tests/postgres（PostgreSQL 17）→  10 passed
ruff check src tests scripts          →  All checks passed!
ruff format --check src tests scripts →  all files already formatted
```

測試透過完整 MCP 協定呼叫正式工具（`mcp.Client(server)`），外加兩個真正的子程序測試（stdio、streamable-http）。跳過的 10 個是 PostgreSQL 測試，需要 Docker；在 PostgreSQL 17 上實跑全部通過（防竄改觸發器擋得住 owner 的 UPDATE / DELETE / TRUNCATE、`emcp_app` 沒有修改權限也刪不掉觸發器、advisory lock 下 40 筆並發寫入雜湊鏈完整、竄改可偵測、收回 INSERT 或序列權限與唯讀時寫入工具會被擋下、端到端）。

### 每源獨立 timeout

Knowledge Base 注入 10 秒延遲、每源 timeout 用預設的 2 秒，`scripts/demo_search.py ORD-1001 --fault knowledge_base=timeout:delay=10` 連跑 5 次：

| 次 | 整體 `elapsed_ms` | KB（被切掉） | Issue Tracker | Operational DB | client 端量到的時間 |
|---:|---:|---:|---:|---:|---:|
| 1 | 2005 | 2003 | 1 | 3 | 2.08 s |
| 2 | 2014 | 2011 | 2 | 5 | 2.11 s |
| 3 | 2016 | 2013 | 1 | 3 | 2.11 s |
| 4 | 2010 | 2007 | 1 | 3 | 2.11 s |
| 5 | 2007 | 2004 | 1 | 3 | 2.08 s |

10 秒的慢來源被壓在 2 秒出頭，另外兩個來源幾毫秒就回來，而且結果照常出現在回應裡。測試 `test_a_10s_source_is_cut_at_the_default_2s_timeout` 斷言整體時間在 2.0 到 2.5 秒之間。

### 突變測試：測試真的抓得到錯嗎？

`scripts/mutation_check.py` 逐一把關鍵機制弄壞（只改記憶體、不動檔案），先跑一次沒有突變的基準（必須通過），再套上突變重跑（必須有測試失敗）：

| 突變 | 階段 | 弄壞了什麼 | 基準 | 套上突變後 | 結果 |
|---|---|---|---|---|---|
| `audit-chain-unlocked` | Stage 2 | 稽核雜湊鏈拿掉 `asyncio.Lock`，SQLite 改用 `BEGIN DEFERRED` | 2 passed | 2 failed | 抓到 |
| `fail-open-writes` | Stage 2 | 寫入前不檢查稽核庫（拿掉 fail-closed） | 2 passed | 2 failed | 抓到 |
| `shared-fault-state` | Stage 3 | 故障注入器改成全域共用狀態 | 56 passed | 4 failed | 抓到 |
| `order-cas-blind` | Stage 3 | 訂單 compare-and-set 不檢查目前狀態 | 1 passed | 1 failed | 抓到 |
| `no-per-source-timeout` | Stage 4 | 拿掉每個來源各自的 `asyncio.wait_for` | 2 passed | 2 failed | 抓到 |
| `gather-raises` | Stage 4 | `asyncio.gather` 改成 `return_exceptions=False` | 4 passed | 4 failed | 抓到 |
| `global-timeout-only` | Stage 4 | 只對整個 `gather` 套一個總時限 | 5 passed | 3 failed | 抓到 |
| `pii-unmasked` | Stage 4 | 遮罩時一律使用 admin 權限 | 8 passed | 6 failed（admin 的 2 個本來就該通過） | 抓到 |
| `pg-advisory-lock-removed` | Stage 5 | PostgreSQL 拿掉 `pg_advisory_xact_lock` | 1 passed | 1 failed（連跑 3 次都抓到：雜湊鏈在第 2 筆分岔） | 抓到 |

```bash
python scripts/mutation_check.py                       # 全部；任何突變沒被抓到，結束碼為 1
EMCP_TEST_POSTGRES=localhost:55432 python scripts/mutation_check.py --only pg-advisory-lock-removed
```

最值得一看的是 `global-timeout-only`：只對整個 `gather` 套一個總時限，回應時間一樣壓得住，但慢的來源一到期會連正常來源的結果一起丟掉。只量回應時間的測試抓不到它，這裡的測試另外斷言「正常來源的結果還在」。開發過程中也靠突變測試抓到一個寫得太弱的測試：訂單並發更新的測試原本因為時間差，第二個請求其實是被狀態機擋下、根本沒走到 compare-and-set；加上同步點強制兩個請求都先讀到舊狀態後才有效。

---

## 設計取捨與已知限制

**刻意的取捨**

- **不自動重試 429**：時間預算只有 2 秒，對 429 重試只會加重上游負擔；`retry_after_sec` 交給呼叫的 agent 決定。寫入也不自動重試（非冪等）；寫入逾時回 `TIMEOUT` 並註明「結果未知，請先查詢再決定是否重送」。
- **寫入後不重讀**：三個寫入都用上游回應或已知的值組回結果，避免「寫入成功、回讀失敗卻回報錯誤」的半套狀態。
- **部分失敗不是錯誤**：`partial_degraded` 時 `is_error=false`；只有請求的來源全部失敗才 `is_error=true`。
- **資料庫壞掉不讓伺服器起不來**：稽核庫壞掉 → 唯讀服務；營運庫壞掉 → 只有那個來源回 `UNAVAILABLE`，之後每次呼叫會重試初始化。

**已知限制**

- **streamable-http 沒有傳輸層認證**：身分只靠工具參數加上 actor 名冊驗證。預設只綁 `127.0.0.1`，啟動時印出警告；不要對外開放。正式環境應改用 OAuth token 決定身分（介面在 `security/identity.py`，替換點只有一個）。
- **只在 Python 3.13 上測試過**；`requires-python >= 3.11`，但 3.11 / 3.12 沒有實際跑過。
- **上游是假的**：Issue Tracker 與 Knowledge Base 是記憶體內的假伺服器，伺服器重啟後回到假資料初始狀態；只有營運庫與稽核庫會持久化。
- **雜湊鏈抓不到「把最後幾筆整段砍掉」**：需要定期把最新 `row_hash` 送到外部錨點，本專案不做。資料表 owner 也可以 `DROP TABLE`，所以伺服器不使用 owner 帳號。
- **稽核的 email 遮罩只認英數字的地址**：帳號含中文或重音字母（`王小明@example.com`、`josé@example.com`）、中文網域（`jane@例子.com`）、網域用全形字母或句點（`jane@example．com`）目前不會遮，會原樣寫進稽核。
- **spool 檔不會自動補寫**回稽核庫，需要人工處理。
- **沒有 Alembic**：schema 用 `create_all` 加依方言的觸發器 DDL 建立。
- SQLite 模式的金額欄位沒有真正的定點小數型別，精確的金額請用 PostgreSQL（`NUMERIC(12,2)`）。

---

## 專案結構

```
src/enterprise_mcp/
├── __main__.py              python -m enterprise_mcp [serve|migrate] --transport stdio|streamable-http
├── server.py                EnterpriseServer：SecureMCPServer + lifespan + 六支工具
├── config.py                Settings（EMCP_* 環境變數）
├── container.py             依賴組裝與降級啟動
├── schemas/                 對外契約（Pydantic v2，extra=forbid、frozen、validator 強制不變式）
├── security/
│   ├── interceptor.py       SecureMCPServer.call_tool：身分 → RBAC → fail-closed → 執行 → 稽核
│   ├── rbac.py              權限矩陣與工具政策
│   ├── identity.py          Actor 名冊
│   ├── audit.py             AuditLogger：append-only、雜湊鏈、spool
│   ├── sanitizer.py         稽核 payload 遮罩
│   └── scope.py             RequestScope（handler 取得已驗證身分）
├── adapters/
│   ├── base.py              SourceAdapter 介面、AdapterError、HTTP 錯誤翻譯
│   ├── faults.py            FaultSpec / FaultInjector
│   ├── matching.py          共用的關鍵字比對與 0..1 評分
│   ├── issue_tracker/       假 Jira client + adapter
│   ├── knowledge_base/      假 Notion client + adapter
│   └── operational_db/      SQLAlchemy repository + adapter（含 SQLSTATE 翻譯）
├── services/context_search.py   並發扇出、每源 timeout、降級彙整
├── tools/                   六支工具的 handler
├── persistence/             資料表、觸發器 DDL、engine 工廠
└── seed/                    actors.json、issues.json、kb_pages.json、operational.json
tests/
├── unit/                    契約、RBAC、身分、遮罩、故障注入、錯誤翻譯
├── integration/             攔截器、稽核、Adapter、跨源搜尋、工具行為（全部走 MCP 協定）
├── e2e/                     stdio 與 streamable-http 子程序
└── postgres/                真實 PostgreSQL（設定 EMCP_TEST_POSTGRES 才跑）
scripts/
├── demo_search.py           不需要 MCP client 的降級示範
└── mutation_check.py        突變測試
docs/architecture.md         完整設計文件（各階段的決策與理由）
docker-compose.yml · docker/postgres/init.sql · .env.example
```

---

## 授權

[MIT](LICENSE)
