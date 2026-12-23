# Enterprise Multi-Source MCP Server — 架構藍圖（Stage 1）

> 狀態：Stage 1–5 已完成（2026-12-19）。使用說明、實測數據與已知限制見 [README](../README.md)。
> 規格的事實來源是程式碼；本文件說明「為什麼」與資料怎麼流。

## 0. 目標與邊界

展現處理企業環境混亂的四種能力，每一項都由程式碼強制、由測試證明：

| 能力 | 強制點 | 證明 |
|---|---|---|
| 異質資料源整合 | 每個 Adapter 把來源原生格式（Jira JSON、Notion blocks、SQL rows）轉成 `ContextItem` | 三源並發查詢測試 |
| 故障隔離 | `services/context_search.py`：每源獨立 timeout + 例外轉成 `DegradedSource` | 429 / timeout / 503 注入測試 |
| 最小權限 | `SecureMCPServer.call_tool` 攔截器 + `security/rbac.py` 權限表 | viewer 寫入被拒測試 |
| 不可竄改稽核 | DB 觸發器 + 只有 append 的 API + 雜湊鏈 | 稽核紀錄 / 竄改偵測測試 |

## 1. 目錄結構

```
enterprise-mcp-server/
├── pyproject.toml                      [S1] 依賴、pytest、ruff
├── .env.example                        [S2] 所有 EMCP_* 設定
├── docker-compose.yml                  [S3] PostgreSQL 17（+ 選用的 HTTP server）
├── docker/postgres/init.sql            [S3] 建立 emcp_ops / emcp_audit、owner / app 帳號、REVOKE
├── README.md                           [S5]
├── docs/architecture.md                [S1] 本文件
├── src/enterprise_mcp/
│   ├── __main__.py                     [S4] python -m enterprise_mcp [serve|migrate] --transport stdio|streamable-http
│   ├── server.py                       [S4] SecureMCPServer 實例、lifespan、註冊工具（薄）
│   ├── config.py                       [S2] Settings（pydantic-settings，前綴 EMCP_）
│   ├── container.py                    [S2] AppContainer：組裝 engines / adapters / audit / faults
│   ├── schemas/                        [S1] 對外契約（MCP 工具的輸入與輸出）
│   │   ├── common.py                   Role / SourceName / ToolName / Permission / ErrorCode / ToolError / ToolResponseBase
│   │   ├── context.py                  ContextItem（kind 區分的 attributes）/ DegradedSource / SearchEnterpriseContextResponse
│   │   ├── issues.py                   Issue / CreateIssueResponse
│   │   ├── knowledge.py                KbPage / UpdateKbPageResponse
│   │   ├── operations.py               Customer / Order / 訂單狀態機 / Query… / UpdateOrderStatusResponse
│   │   └── audit.py                    AuditRecord / 雜湊鏈契約 / GetAuditLogsResponse
│   ├── security/
│   │   ├── rbac.py                     [S1] 權限矩陣 ROLE_PERMISSIONS、工具政策 TOOL_POLICIES
│   │   ├── identity.py                 [S2] ActorDirectory：actor 是否被授予聲稱的 role
│   │   ├── interceptor.py              [S2] SecureMCPServer（覆寫 call_tool）+ CallGuard：身分 → RBAC → 執行 → 稽核
│   │   ├── scope.py                    [S2] RequestScope（ContextVar）：handler 取得已驗證身分與 request_id
│   │   ├── audit.py                    [S2] AuditLogger：append-only、雜湊鏈、verify_chain、spool
│   │   └── sanitizer.py                [S2] 稽核 payload 遮罩
│   ├── persistence/
│   │   ├── tables.py                   [S1] customers / orders / audit_logs（SQLAlchemy Core）
│   │   ├── ddl.py                      [S1] audit_logs 只能新增的觸發器（SQLite / PostgreSQL）
│   │   └── db.py                       [S2] async engine 工廠、建表、套用觸發器
│   ├── adapters/
│   │   ├── base.py                     [S3] SourceAdapter Protocol、AdapterError 家族
│   │   ├── faults.py                   [S3] FaultSpec / FaultInjector
│   │   ├── matching.py                 [S3] 三個來源共用的關鍵字比對與 0..1 評分
│   │   ├── issue_tracker/              [S3] client.py（假 Jira API，回 Jira 形狀 JSON）+ adapter.py（正規化）
│   │   ├── knowledge_base/             [S3] client.py（假 Notion API，回 blocks）+ adapter.py
│   │   └── operational_db/             [S3] repository.py（SQLAlchemy async）+ adapter.py
│   ├── services/
│   │   └── context_search.py           [S4] 並發扇出、獨立 timeout、降級彙整
│   ├── tools/                          [S4] 六支工具的 handler（只做參數 → service → 回應）
│   └── seed/                           [S2/S3] actors.json、issues.json（Jira 形狀）、kb_pages.json、operational.json
└── tests/
    ├── conftest.py                     [S2] 暫存 SQLite、container、故障注入 fixture
    ├── unit/                           [S1~] 契約、RBAC、遮罩、雜湊鏈、故障注入、狀態機
    ├── integration/                    [S4] 扇出降級、寫入工具 + 稽核
    └── e2e/                            [S4] 透過 mcp.Client(server) 走完整 MCP 協定
```

套件放在 `src/enterprise_mcp/`（src layout），對應需求裡的 `src/adapters/`、`src/security/`、`src/server.py`；
這樣 import 是 `enterprise_mcp.adapters`，不會出現 `from src...`。

## 2. 請求資料流

```
MCP Client（Claude Desktop / MCP Inspector / 測試用 mcp.Client）
   │ tools/call {name, arguments{actor_id, role, ...}}
   ▼
SDK _handle_call_tool ──► SecureMCPServer.call_tool(name, arguments, ctx)   ← 唯一執行點，在 SDK 驗參數之前
   │ 1 產生 request_id、開始計時
   │ 2 policy = TOOL_POLICIES[name]              無 → DENIED(NO_POLICY)
   │ 3 身分：actor_id / role 原值 → ActorDirectory  → INVALID_ROLE / UNKNOWN_ACTOR / ROLE_NOT_GRANTED
   │ 4 missing = required − ROLE_PERMISSIONS[role] → INSUFFICIENT_PERMISSIONS
   │   └ 任何拒絕：寫稽核 DENIED，回 policy.response_model.failure(...)，is_error=True
   │ 5 寫入工具：稽核庫健康檢查，失敗 → AUDIT_UNAVAILABLE（不執行，fail-closed）
   │ 6 super().call_tool(...)，寫入工具包 wait_for(EMCP_WRITE_TIMEOUT_SEC)
   │   （SDK 在這裡才驗參數 → INVALID_ARGUMENT）
   │ 7 依 structured_content.status 設 is_error、決定 outcome
   │ 8 policy.audit == ALWAYS → 寫稽核 SUCCESS / FAILED + latency_ms
   │ 9 未預期例外 → INTERNAL_ERROR（不外洩 stack trace），仍寫稽核
   ▼
tools/*  ──►  services/context_search（扇出）  或  單一 Adapter
   ▼
Adapter：來源原生格式 → ContextItem / Issue / KbPage / Order；上游錯誤 → AdapterError
   ▼
Fake vendor client（transport 層）◄── FaultInjector：429 / timeout / 503 / flaky / latency
   ▼
記憶體假資料（Issue Tracker、KB）           SQLAlchemy async → SQLite | PostgreSQL（營運庫）

稽核：AuditLogger ──► 獨立的稽核庫（EMCP_AUDIT_DATABASE_URL）
```

為什麼用「覆寫 `call_tool`」而不是每支工具掛 decorator：
- 一個執行點，新增工具忘了掛 decorator 也不會漏；沒登記政策的工具直接拒絕。
- 在 SDK 驗參數之前執行，所以亂填 role、不存在的 actor 也會被攔下並留下 DENIED 紀錄。
- `call_tool(name, arguments, context)` 是 MCPServer 的公開方法，`_handle_call_tool` 每次都經過它（已讀 SDK 原始碼確認）。
  SDK 另有 `middleware` 參數，但文件標示為 Provisional，所以不用它。

## 3. 對外契約（Pydantic Schemas）

完整定義見 `src/enterprise_mcp/schemas/`。重點：

**共同外殼 `ToolResponseBase`**（所有工具回應都繼承）

| 欄位 | 型別 | 說明 |
|---|---|---|
| `request_id` | str | 同一筆會出現在稽核紀錄 |
| `tool_name` | `ToolName` | |
| `status` | `"ok" \| "partial_degraded" \| "failed"` | 只有聚合查詢允許 `partial_degraded` |
| `error` | `ToolError \| None` | 不變式：`status == "failed"` 若且唯若 `error` 有值 |
| `elapsed_ms` | int ≥ 0 | |

**`ToolError`**：`code`（ErrorCode）、`message`、`retryable`、`retry_after_sec`、`permission`。
`code == PERMISSION_DENIED` 時 `permission` 必填：`tool_name`、`role`、`reason`、`required_permissions`、`missing_permissions`。

**`SearchEnterpriseContextResponse`**：外殼 + `query`、`sources_requested`、`results: list[ContextItem]`、`degraded_sources: list[DegradedSource]`。
validator 強制：`status` 必須與來源結果一致（全成功 ok、部分失敗 partial_degraded、全失敗 failed）；`results` 只能來自成功的來源。

**`ContextItem`**：`source`、`source_ref`、`title`、`snippet`、`url`、`score`（0..1）、`updated_at`（帶時區）、
`attributes`（以 `kind` 區分：`issue` / `kb_page` / `customer` / `order`，kind 必須對應正確的 source）。

**`DegradedSource`**：`source`、`error_code`（`RATE_LIMITED` / `TIMEOUT` / `UNAVAILABLE` / `INTERNAL_ERROR`）、`retry_after_sec`、`message`、`elapsed_ms`。

**錯誤碼**：`PERMISSION_DENIED`、`INVALID_ARGUMENT`、`NOT_FOUND`、`CONFLICT`、`RATE_LIMITED`、`TIMEOUT`、`UNAVAILABLE`、`AUDIT_UNAVAILABLE`、`INTERNAL_ERROR`。

「強型別」的意思：封閉集合用 Enum / Literal、`extra="forbid"`、`frozen=True`、長度與格式限制。
不開 pydantic `strict=True`，因為 MCP 參數是 JSON，日期與金額必須能從字串解析。

### 工具介面

| 工具 | 參數（`actor_id: str`、`role: Role` 每支都有） | 回應 |
|---|---|---|
| `search_enterprise_context` | `query`(1–500)、`sources: list[SourceName] \| None`（至少 1 個）、`limit_per_source`(1–20, 預設 5) | `SearchEnterpriseContextResponse`（含每源摘要 `source_stats`） |
| `create_issue` | `title`(3–200)、`description`(≤10k)、`priority`=medium、`labels`(≤20)、`project_key`="OPS" | `CreateIssueResponse` |
| `update_kb_page` | `page_id`、`content`(1–50k)、`mode`=replace\|append、`expected_version`（樂觀鎖，可省略） | `UpdateKbPageResponse` |
| `query_operational_db` | `entity`=customer\|order、`customer_id`、`order_id`、`status`、`name_contains`、`limit`(1–100, 預設 20)；篩選條件與 entity 不符 → `INVALID_ARGUMENT` | `QueryOperationalDbResponse` |
| `update_order_status` | `order_id`、`new_status`、`reason`(3–500)、`expected_current_status`（可省略） | `UpdateOrderStatusResponse` |
| `get_audit_logs` | `filter_actor_id`、`tool_name`、`outcome`、`since`、`until`、`after_seq`、`limit`(1–500, 預設 50)、`verify_chain`=false | `GetAuditLogsResponse` |

`query_operational_db` 不接受任意 SQL：只有白名單欄位的結構化篩選、參數綁定、筆數上限。讓 LLM 傳 SQL 等於開了注入與撈資料的洞。
`update_order_status` 依狀態機檢查（`schemas/operations.py`），不合法的轉換回 `CONFLICT`、不寫入。

## 4. 最小權限（RBAC）

### 權限矩陣（`security/rbac.py: ROLE_PERMISSIONS`）

| 權限 | viewer | operator | admin |
|---|:-:|:-:|:-:|
| `issues:read` / `kb:read` / `ops:read` | ✓ | ✓ | ✓ |
| `issues:write` | | ✓ | ✓ |
| `kb:write` | | ✓ | ✓ |
| `ops:write` | | | ✓ |
| `audit:read` | | | ✓ |
| `ops:read_pii`（欄位層級：未持有者看到遮罩 email） | | | ✓ |

### 工具政策（`TOOL_POLICIES`）

| 工具 | 類型 | 需要的權限 | 稽核 | target_source |
|---|---|---|---|---|
| `search_enterprise_context` | 讀 | 依 `sources` 推導各來源的 `*:read`（解析不了 → 要求全部） | 僅拒絕時 | `multi` |
| `query_operational_db` | 讀 | `ops:read` | 僅拒絕時 | `operational_db` |
| `create_issue` | 寫 | `issues:write` | 每次 | `issue_tracker` |
| `update_kb_page` | 寫 | `kb:write` | 每次 | `knowledge_base` |
| `update_order_status` | 寫 | `ops:write` | 每次 | `operational_db` |
| `get_audit_logs` | 讀 | `audit:read` | 每次（誰看過稽核紀錄也要留痕） | `audit_log` |

結果：viewer = 兩支讀取工具；operator = 讀取 + `create_issue`、`update_kb_page`；admin = 全部。

### 身分（已決定：Actor 名冊）

需求規定 `role` 由呼叫者傳入。若照字面信任，任何人傳 `role="admin"` 就是 admin。採用的做法：
- `seed/actors.json`（或 `EMCP_ACTORS_FILE`）列出每個 actor 被授予的 role：`u-admin-01`、`u-operator-01`、`u-viewer-01`。
- 聲稱的 role 不可高於被授予的 role（admin 可以降權以 viewer 身分呼叫）。不符 → `PERMISSION_DENIED`（`ROLE_NOT_GRANTED`），並寫稽核。
- 正式環境的身分應來自 HTTP transport 的 OAuth token；本專案不做 OAuth，名冊是它的替身。

## 5. 稽核紀錄（Audit Log）

### 寫入範圍

- 寫入工具：每次都寫（SUCCESS / FAILED / DENIED）。
- 讀取工具：被拒絕時寫 DENIED（所有越權嘗試都留痕）；`get_audit_logs` 每次都寫。
- 參數驗證失敗（已通過授權）：寫入工具記 FAILED + `INVALID_ARGUMENT`。

### `audit_logs` 資料表（`persistence/tables.py`；SQLite 對照如下，PostgreSQL 用 BIGSERIAL / UUID / TIMESTAMPTZ / JSONB）

```sql
CREATE TABLE audit_logs (
    seq               INTEGER PRIMARY KEY AUTOINCREMENT,  -- 鏈的順序，永不重用
    audit_id          CHAR(32)     NOT NULL UNIQUE,        -- UUID
    timestamp_utc     DATETIME     NOT NULL,
    request_id        VARCHAR(64)  NOT NULL,               -- 對應工具回應的 request_id
    actor_id          VARCHAR(128) NOT NULL,
    role              VARCHAR(32)  NOT NULL,               -- 聲稱的 role 原字串（可能不合法，所以不加 CHECK）
    tool_name         VARCHAR(64)  NOT NULL,
    target_source     VARCHAR(32)  NOT NULL CHECK (target_source IN
                        ('issue_tracker','knowledge_base','operational_db','audit_log','multi','unknown')),
    sanitized_payload JSON         NOT NULL,
    outcome           VARCHAR(8)   NOT NULL CHECK (outcome IN ('SUCCESS','DENIED','FAILED')),
    error_code        VARCHAR(32),                         -- PERMISSION_DENIED / RATE_LIMITED / CONFLICT …
    latency_ms        INTEGER      NOT NULL CHECK (latency_ms >= 0),
    prev_hash         VARCHAR(64)  NOT NULL,               -- 前一筆的 row_hash；第一筆為 64 個 0
    row_hash          VARCHAR(64)  NOT NULL UNIQUE
);
CREATE INDEX ix_audit_actor_ts   ON audit_logs (actor_id, timestamp_utc);
CREATE INDEX ix_audit_tool_ts    ON audit_logs (tool_name, timestamp_utc);
CREATE INDEX ix_audit_outcome_ts ON audit_logs (outcome, timestamp_utc);
-- 觸發器（persistence/ddl.py）：UPDATE / DELETE → RAISE(ABORT, 'audit_logs is append-only')
```

必要欄位之外加了 `seq`、`request_id`、`error_code`、`prev_hash`、`row_hash`。

### 不可竄改的三層防護

1. **資料庫觸發器**：UPDATE / DELETE（PostgreSQL 另含 TRUNCATE）一律中止。PostgreSQL 再由 `init.sql` 讓伺服器用的 `emcp_app` 帳號對 audit_logs 只有 SELECT / INSERT，建表與觸發器由 `emcp_owner` 執行（`python -m enterprise_mcp migrate`），所以伺服器帳號連觸發器都刪不掉。
2. **應用層**：`AuditLogger` 只有 `append` / `query` / `verify_chain`，沒有修改或刪除的 API。
3. **雜湊鏈**：`row_hash = sha256(prev_hash + canonical_json(HASHED_FIELDS))`（欄位清單在 `schemas/audit.py`）。繞過觸發器改資料或刪中間某筆，`verify_chain` 會回報 `first_broken_seq`。寫入時要串行：同程序用 `asyncio.Lock`，SQLite 用 `BEGIN IMMEDIATE`，PostgreSQL 用 `pg_advisory_xact_lock`。

已知限制：雜湊鏈抓不到「把最後幾筆整段砍掉」，要靠把最新 `row_hash` 定期送到外部錨點，本專案不做。

### 稽核庫壞掉時

- 寫入工具 fail-closed：執行前檢查稽核庫，不可用就回 `AUDIT_UNAVAILABLE`，不執行。沒有紀錄就不准寫。
- 執行後才寫稽核失敗（極小的時間窗）：寫到本地 `data/audit_spool.jsonl` 並發 CRITICAL log，不會吞掉。

### payload 遮罩（`security/sanitizer.py`）

- `actor_id`、`role` 有獨立欄位，不進 payload。
- 鍵名包含 `password`、`secret`、`token`、`api_key`、`authorization`、`cookie`、`credential`、`private_key`、`ssn`、`credit_card`、`card_number`、`cvv`（不分大小寫）→ `"[REDACTED]"`。
- 值的樣式：PEM 私鑰、`Bearer …`、JWT、`sk-…` → `"[REDACTED]"`（寧可多遮：漏掉的代價是金鑰外洩）；email → `j***@example.com`；13–19 位連續數字 → `****1234`。
- 長文字（> 256 字，例如 KB 內容）→ `{"redacted": "long_text", "length": N, "sha256": "…"}`：證明寫了什麼，但不把內容複製進稽核庫。
- 巢狀深度 > 5、list > 50 筆截斷。

## 6. 異質資料源 Adapter

### 統一介面（`adapters/base.py`）

```python
class SourceAdapter(Protocol):
    name: SourceName
    async def search(self, query: str, *, limit: int) -> list[ContextItem]: ...
```

只有「讀取 / 搜尋」是統一介面；寫入是各來源特有的強型別方法（`IssueTrackerAdapter.create_issue`、
`KnowledgeBaseAdapter.update_page`、`OperationalDbAdapter.query / update_order_status`），不硬塞成一個 `write(dict)`。

每個 Adapter 分兩層：**client**（說來源的「方言」：Jira 的 `fields.summary`、Notion 的 `rich_text` blocks；失敗時丟
帶 HTTP status 的 `UpstreamHTTPError`）與 **adapter**（正規化 + 錯誤翻譯）。之後換成真的 GitHub / Jira / Notion，
只要把假 client 換成 httpx client，正規化與錯誤對照不動。

### 上游錯誤對照

| 上游狀況 | AdapterError | ErrorCode | retryable |
|---|---|---|---|
| HTTP 429（DB：too many connections, SQLSTATE 53300） | `RateLimitedError` | `RATE_LIMITED` | 是，帶 `Retry-After` |
| HTTP 502 / 503、連線被拒 | `UnavailableError` | `UNAVAILABLE` | 是 |
| 超過 timeout | （asyncio `TimeoutError`） | `TIMEOUT` | 是 |
| HTTP 404 / 查無資料 | `NotFoundError` | `NOT_FOUND` | 否 |
| HTTP 409、版本不符、不合法的狀態轉換 | `ConflictError` | `CONFLICT` | 否 |
| 其他未預期例外 | — | `INTERNAL_ERROR` | 否（訊息不外洩細節，完整 stack 只進 log） |

### 故障注入（`adapters/faults.py`）

注入點在 client 的 transport 層，模擬的是「網路另一端出事」，Adapter 的錯誤翻譯會被真實地走過一次。

```bash
EMCP_FAULT_ISSUE_TRACKER=rate_limit:retry_after=30
EMCP_FAULT_KNOWLEDGE_BASE=timeout:delay=10
EMCP_FAULT_OPERATIONAL_DB=unavailable
```

| 模式 | 參數（預設值） | HTTP 型來源 | Operational DB |
|---|---|---|---|
| `none` | | 正常 | 正常 |
| `rate_limit` | `retry_after`=30 | 429 + Retry-After | too many connections |
| `timeout` | `delay`=30 秒 | `asyncio.sleep(delay)`（可被取消） | 同左 |
| `unavailable` | | 503 | connection refused |
| `flaky` | `p`=1.0、`seed` | 以機率 p 回 503（給 seed 可重現） | 同左 |
| `latency` | `ms` | 延遲後正常回應 | 同左 |

測試不用環境變數，直接 `container.faults.set(SourceName.KNOWLEDGE_BASE, FaultSpec(mode="timeout", delay_sec=10))`。

## 7. 並發與降級（`services/context_search.py`）

```python
async def _query_one(adapter) -> SourceOutcome:          # 每個來源自己把例外變成值
    started = monotonic()
    try:
        items = await asyncio.wait_for(adapter.search(query, limit=n),
                                       timeout=settings.source_timeout_sec)   # 預設 2.0 秒
        return SourceOutcome.ok(adapter.name, items, elapsed(started))
    except TimeoutError:      return SourceOutcome.degraded(adapter.name, TIMEOUT, ...)
    except AdapterError as e: return SourceOutcome.degraded(adapter.name, e.code, e.retry_after_sec, ...)
    except Exception:         log.exception(...); return SourceOutcome.degraded(adapter.name, INTERNAL_ERROR, ...)

outcomes = await asyncio.gather(*(_query_one(a) for a in selected), return_exceptions=True)
# 第二道網：gather 仍收到的 BaseException（例如子任務被取消）也轉成 DegradedSource，不往外丟
```

- 結果依 `score` 降冪、`updated_at` 降冪合併；`status` 由成功 / 失敗來源數推導（schema validator 會再檢查一次）。
- 總耗時上限 ≈ 單一來源 timeout + 少量額外開銷，因為各來源並行、各自計時。
- **不在扇出裡自動重試**：時間預算只有 2 秒，對 429 重試只會加重上游負擔；把 `retry_after_sec` 交給呼叫的 agent 決定。
- **寫入不自動重試**（非冪等）。寫入逾時回 `TIMEOUT`，訊息註明「結果未知，請先查詢再決定是否重送」。
- 全程只用 async I/O（aiosqlite / asyncpg）。同步阻塞的呼叫會卡住事件迴圈，`wait_for` 取消不了它，隔離就失效了。

## 8. 設定（`config.py`，前綴 `EMCP_`）

| 變數 | 預設 | 說明 |
|---|---|---|
| `EMCP_OPS_DATABASE_URL` | `sqlite+aiosqlite:///./data/ops.db` | 營運庫 |
| `EMCP_AUDIT_DATABASE_URL` | `sqlite+aiosqlite:///./data/audit.db` | 稽核庫（與營運庫分開） |
| `EMCP_SOURCE_TIMEOUT_SEC` | `2.0` | 聚合查詢每源 timeout |
| `EMCP_WRITE_TIMEOUT_SEC` | `5.0` | 寫入工具 timeout |
| `EMCP_ACTORS_FILE` | 內建 `seed/actors.json` | actor → 被授予的 role |
| `EMCP_OPS_MIGRATION_URL` / `EMCP_AUDIT_MIGRATION_URL` | 未設定 | 有建表權限的帳號；設定了就由它建表，執行時的連線不碰 schema |
| `EMCP_FAULT_ISSUE_TRACKER` / `_KNOWLEDGE_BASE` / `_OPERATIONAL_DB` | `none` | 故障注入 |
| `EMCP_SEED_ON_STARTUP` | `true` | 空資料庫時灌入假資料 |
| `EMCP_LOG_LEVEL` | `INFO` | log 一律寫 stderr（stdio transport 的 stdout 是協定通道） |

切到 PostgreSQL：`docker compose up -d postgres`，再把兩個 URL 改成 `postgresql+asyncpg://emcp_app:...@localhost:5432/emcp_ops`（`emcp_audit`）。

## 9. 已確認的決策

1. **身分驗證**：已決定採用名冊驗證（§4 身分）。未知 actor、無效 role、提權一律 `PERMISSION_DENIED` 並寫稽核。
2. 以下已確認：
   - 用 `mcp` 2.x 的 `MCPServer`（FastMCP 在 2.0 改名，舊 import 會報錯），`mcp>=2.4,<3`。
   - RBAC 執行點是覆寫 `call_tool` 的攔截器，不是逐支 decorator（理由見 §2）。
   - 營運庫與稽核庫分開兩個連線字串。
   - 稽核超出需求的部分：雜湊鏈、讀取工具的 DENIED 也記、`get_audit_logs` 本身也記、稽核庫壞掉時寫入 fail-closed。
   - `ops:read_pii` 欄位層級遮罩（只有 admin 看得到完整 email）。
   - 不接受任意 SQL；訂單狀態機；`update_kb_page` / `update_order_status` 支援樂觀鎖參數。

## 10. 測試計畫

| # | 需求情境 | 測試 | 斷言 |
|---|---|---|---|
| 1 | 三源正常並發查詢 | `integration/test_search_fanout.py::test_all_sources_ok` | status=ok、三源都有結果、degraded 為空 |
| 2 | 單源 429 | `::test_one_source_rate_limited` | partial_degraded、該源 `RATE_LIMITED` + `retry_after_sec=30`、另兩源有結果 |
| 3 | 單源 timeout 不拖慢整體 | `::test_timeout_is_bounded`（注入 delay=10s、timeout=0.5s）與 `::test_default_timeout_is_2s` | 總耗時 < timeout + 0.3s、該源 `TIMEOUT` |
| 4 | viewer 寫入被攔 | `integration/test_write_tools_rbac.py::test_viewer_cannot_write`（三支寫入工具各一） | `PERMISSION_DENIED` + `missing_permissions`、稽核有 DENIED、業務資料沒變 |
| 5 | operator / admin 寫入留痕 | `::test_operator_writes_audited`、`::test_admin_updates_order_audited` | 稽核 SUCCESS、payload 已遮罩、latency_ms、雜湊鏈驗證通過 |

另外：operator 改訂單被拒、非 admin 讀稽核被拒、偽造 role / 未知 actor 被拒且留痕、稽核 UPDATE/DELETE 被觸發器擋、
竄改後 `verify_chain` 抓到、遮罩規則、全部故障模式 × 三源、**e2e：用 `mcp.Client(server)` 走完整協定**（鎖住攔截器沒被 SDK 改版繞過）、
PostgreSQL 版（`@pytest.mark.postgres`，設了 `EMCP_TEST_POSTGRES_URL` 才跑）。

## 11. 刻意不做

- 真的呼叫 GitHub / Jira / Notion API（替換點在 client 層）。
- HTTP transport 的 OAuth（身分用參數 + 名冊替代）。
- Alembic migration（`create_all` + 依方言的觸發器 DDL）、circuit breaker、自動重試、稽核鏈外部錨定、多租戶。

## 12. 已知風險與待驗證的假設

- 攔截器依賴 SDK 的 `_handle_call_tool` 呼叫 `self.call_tool`（已讀 main 分支原始碼）。用版本上限與 e2e 測試鎖住。
- ~~失敗回應要同時 `is_error=True` 並保留 `structured_content`~~：Stage 2 已驗證。SDK 只在 `is_error=False` 時驗證 output schema，所以失敗形狀由我們自己的測試用 jsonschema 對照每支工具公告的 schema；另有 stdio 子程序測試走真正的 JSON 往返。
- 本機只有 Python 3.13；`requires-python >= 3.11`，但 3.11 沒有實際跑過。

## 13. Stage 2 實作備註

- **handler 不信任參數裡的 `actor_id` / `role`**：已驗證的身分、request_id、有效權限一律從 `security.scope.current_scope()` 取得。攔截器是 request_id 的唯一來源，handler 回傳不同的 request_id 會被校正並記 warning。
- **雜湊鏈併發**：同程序 `asyncio.Lock`；跨程序 SQLite `BEGIN IMMEDIATE`（`persistence/db.py` 自己發 BEGIN）、PostgreSQL `pg_advisory_xact_lock`。「讀最後一筆 row_hash → 算雜湊 → INSERT」在同一個交易內。測試涵蓋同程序 25 筆並發與兩個 AuditLogger（模擬兩個程序）30 筆並發。
- **Fail-closed 的判定**：`AuditLogger.ping()` 真的 INSERT 一列再回復，成功才算可用；SQLite 另外要在 `EMCP_AUDIT_BUSY_TIMEOUT_SEC` 內拿到寫鎖。只做 SELECT 不夠：唯讀的資料庫與沒有 INSERT 權限的帳號都會通過。試寫自己給負的 `seq`，因為 PostgreSQL 的序列不隨交易回復，取號會讓稽核紀錄出現像被刪過的缺號；序列權限改用 `has_sequence_privilege` 確認。代價是 PostgreSQL 每次試寫留下一筆看不見的 dead tuple，由 autovacuum 回收。稽核庫在啟動時就壞掉也不會讓伺服器起不來：讀取工具照常服務，寫入工具一律 `AUDIT_UNAVAILABLE`。
- **授權通過之後的失敗**：SDK 參數驗證失敗 → `INVALID_ARGUMENT`（只回欄位與錯誤類型，不回傳入的值）；handler 例外 → `INTERNAL_ERROR`（原始訊息只進 log）；handler 回 `status=failed` → 攔截器把 `is_error` 設成 true。三者都寫 `FAILED`。
- **沒有政策的工具**：啟動時 `verify_tool_policies()` 檢查註冊的工具與 `TOOL_POLICIES` 完全一致（含 output schema 名稱），不一致就拒絕啟動；執行期呼叫不存在的工具名稱 → `NO_POLICY` 拒絕並寫稽核（target_source = `unknown`）。

## 14. Stage 3 實作備註

**跨源關聯的假資料**（`src/enterprise_mcp/seed/`）：三個來源圍繞同一個事故。

| 共同實體 | Issue Tracker | Knowledge Base | Operational DB |
|---|---|---|---|
| 訂單 `ORD-1001` | OPS-1024、SUP-311 | 事後檢討、客戶帳戶筆記 | 訂單本身（paid，USD 12,480） |
| 客戶 Northwind Logistics（`CUST-1001`） | OPS-1024、SUP-311、OPS-1019 | 事後檢討、客戶帳戶筆記 | 客戶與它的三筆訂單 |
| 事故 `INC-2026-118` | OPS-1024、OPS-1025、OPS-1026 | 事後檢討 | 不命中（營運庫沒有事故編號，不硬湊） |

ID 格式依需求範例改為 `ORD-1001` / `CUST-1001`（Stage 1 原本是 `O-50001` / `C-1001`）。

**方言**：Jira 日期是 `2026-11-27T15:12:00.000+0000`、優先度五級（`Highest` → `critical`）；Notion 的標題藏在 `properties.title.title[*].plain_text`、內文要另外抓 blocks、日期是 `...000Z`；營運庫是 SQL rows。三者都在 Adapter 內轉成同一種 `ContextItem`，`score` 由共用的 `matching.score` 算出（0..1），所以能放在一起排序。連續的漢字由 `matching.tokenize` 切成相鄰二字詞；500 字的中文查詢會有 499 個詞，所以營運庫把可搜尋的欄位接起來、每個詞只產生一個 `LIKE`，避免超過 SQLite 的運算式深度上限（1000）。

**避免半套狀態**：建立工單的回應就是完整的 issue、KB 更新的回應附帶最新 blocks、訂單更新用已知的值組回結果，三個寫入都不需要「寫完再讀一次」。

**故障注入的隔離**：狀態屬於 `FaultInjector` 實例，每個 container 一個，沒有全域狀態。`override()` 離開時（包含例外）還原；測試的 `settings` fixture 明確把 `fault_*` 設成 `none`，開發者 shell 裡的 `EMCP_FAULT_*` 不會滲進測試。

**最小權限的 PostgreSQL**：`docker/postgres/init.sql` 建立 `emcp_owner`（建表、建觸發器）與 `emcp_app`（伺服器執行時使用，對 `audit_logs` 只有 SELECT / INSERT，不是 owner 所以刪不掉觸發器）。設定 `EMCP_*_MIGRATION_URL` 時由 owner 建表，`AuditLogger(manage_schema=False)` 只確認資料表存在。

**PostgreSQL 測試**：`tests/postgres/`，`docker compose up -d postgres` 後設定 `EMCP_TEST_POSTGRES=localhost:55432` 執行 `pytest -m postgres`；沒設定時跳過。

## 15. Stage 4 實作備註

**組裝**：`server.py` 的 `EnterpriseServer`（繼承 `SecureMCPServer`）在 lifespan 建立 `AppContainer`，六支工具在 `tools/` 註冊，啟動時 `verify_tool_policies()` 比對工具與 `TOOL_POLICIES`。入口：

```bash
python -m enterprise_mcp                                     # stdio
python -m enterprise_mcp --transport streamable-http --port 8000
python -m enterprise_mcp migrate                             # 用 EMCP_*_MIGRATION_URL 建表
```

工具帶 MCP `ToolAnnotations`：三支讀取工具 `readOnlyHint`，`update_kb_page` / `update_order_status` 標 `destructiveHint`，讓 client 決定是否先問使用者。

**並發降級**（`services/context_search.py`）：

```python
tasks   = [asyncio.wait_for(adapter.search(...), timeout=EMCP_SOURCE_TIMEOUT_SEC) for 每個請求的來源]
results = await asyncio.gather(*tasks, return_exceptions=True)
```

- 每個來源各自計時。只對整個 `gather` 套一個總時限也能壓住回應時間，但慢的來源一到期會連正常來源的結果一起丟掉；測試會抓這種寫法（突變測試驗證過）。
- 狀態以「請求的來源」判定：全成功 `ok`；部分失敗 `partial_degraded`（`is_error=false`，結果照常回傳）；全失敗 `failed`（`is_error=true`，`error.code` 在失敗類型一致時沿用該類型，否則 `UNAVAILABLE`；`retry_after_sec` 取最大值，也就是最慢恢復的來源）。
- 非預期的例外只影響那一個來源，標成 `INTERNAL_ERROR`，訊息固定為 `internal error`，細節只進 log。
- 合併排序：`score` 降冪，同分看 `updated_at`。每筆帶 `source`、`source_ref`、`url`、`attributes.kind`；`source_stats` 列出每個來源的成功與否、筆數、耗時。

**email 遮罩**：handler 把 `current_scope().permissions`（由這次採用的角色決定，不是名冊上限）交給 Adapter。admin 降權成 operator 呼叫時也看到遮罩後的 email。

**測試**：Stage 2 的攔截器測試全部改接正式工具、替身已刪除。原本用「handler 被呼叫次數」證明沒有執行，改成比對真實資料（probe 工單、runbook 版本、ORD-1010 狀態）前後一致。stdio 與 streamable-http 各有一個子程序測試，跑 `python -m enterprise_mcp`。

## 16. Stage 5 收尾

- `scripts/mutation_check.py`：把各階段做過的突變整理成可重現的腳本（突變定義在 `scripts/mutants.py`，由 `scripts/mutation_plugin.py` 在測試子程序的記憶體裡套用，不動檔案）。每個突變先跑基準、再跑突變；需要 PostgreSQL 的突變只在設定 `EMCP_TEST_POSTGRES` 時執行。
- `scripts/demo_search.py`：啟動真正的 stdio 伺服器並以 `EMCP_FAULT_*` 注入故障，README 的 JSON 範例由它產生。
- 上游錯誤訊息改成把 Jira 的 `errorMessages` 陣列攤平成文字（原本會印出 Python list 的括號）；營運庫結果標題改用 ASCII 分隔符，避免主控台編碼問題。
- PostgreSQL 驗證（2026-12-20 補跑）：在 PostgreSQL 17 上 `pytest -m postgres` 5 個全過、完整測試 222 個全過；`pg-advisory-lock-removed` 突變連跑 3 次都被抓到（拿掉鎖後雜湊鏈在第 2 筆分岔）。
