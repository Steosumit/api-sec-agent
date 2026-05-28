# Working Implementation Plan — api-sec-agent

Based on [SRS_1.0.md](file:///home/steosumit/Documents/Repo/api-sec-agent/docs/SRS_1.0.md). Greenfield project — only `docs/` exists.

---

## FR-SEC-02 / FR-SEC-03 Design Decision

> [!IMPORTANT]
> **Choice: Hybrid — Built-in CrewAI `BaseTool` wrappers + external MCP servers via native `mcps=[]` parameter**

### Why NOT pure MCP for everything:
1. **Latency** — MCP adds JSON-RPC serialization overhead per tool call. For hot-path operations like `send_http_request` (called hundreds of times during testing), a native `BaseTool` is ~5x faster.
2. **Debugging** — Built-in tools have Python stack traces. MCP tools have opaque JSON-RPC errors across process boundaries.
3. **Offline capability** — Built-in tools work without any server process running.
4. **State sharing** — Built-in tools can directly access the `ContextManager` singleton. MCP tools need the context serialized and passed in every call.

### Why NOT pure built-in tools:
1. **Extensibility** — Users can't easily add their own security tools without editing Python code.
2. **Tool ecosystem** — MCP servers already exist for filesystem, databases, web search, etc.
3. **Isolation** — External tools (sqlmap, nuclei) are safer to run in separate processes.

### Hybrid approach:

| Layer | Implementation | Tools |
|-------|---------------|-------|
| **Core tools** (hot path) | `crewai.tools.BaseTool` subclasses | `send_http_request`, `parse_har`, `browser_crawl`, `run_ffuf` |
| **OWASP test tools** (medium path) | `crewai.tools.BaseTool` subclasses | `test_bola`, `test_auth_bypass`, `test_mass_assignment`, `test_rate_limit`, `test_ssrf` |
| **External tools** (extensible) | MCP via `mcps=[]` on Agent | sqlmap, nuclei, nikto, nmap, user-added servers |
| **User-added tools** | MCP via `mcp_servers.yaml` → `MCPServerStdio/HTTP/SSE` | Anything the user configures |

### Implementation pattern for the Agentic Tester:

```python
from crewai import Agent
from crewai.mcp import MCPServerStdio, MCPServerHTTP, MCPServerSSE

# Built-in tools (fast, stateful)
from api_sec_agent.tools import HttpRequesterTool, BOLATool, AuthBypassTool, ...

# Load external MCP servers from mcp_servers.yaml
mcp_servers = load_mcp_config("mcp_servers.yaml")  # Returns list of MCPServer* objects

agentic_tester = Agent(
    role="Autonomous API Security Researcher",
    goal="Deep security testing based on primary findings",
    backstory="...",
    tools=[HttpRequesterTool(), BOLATool(), AuthBypassTool(), ...],  # Built-in
    mcps=mcp_servers,  # External MCP (sqlmap, nuclei, user-added)
)
```

---

## Phased Implementation Plan

### Phase 1: Project Skeleton (Day 1)
> Goal: Runnable project with `uv`, all directories, empty modules, Docker setup

| # | Task | Files |
|---|------|-------|
| 1.1 | Initialize uv project | `pyproject.toml` |
| 1.2 | Create full directory tree | All `__init__.py` files, `config/`, `data/`, etc. |
| 1.3 | Create `.env.example` and `.gitignore` | `.env.example`, `.gitignore` |
| 1.4 | Create `Dockerfile` + `docker-compose.yaml` | Root level |
| 1.5 | Install deps and verify `uv run python -c "import crewai"` works | — |
| 1.6 | Install Playwright browsers (`playwright install chromium`) | — |
| 1.7 | Create `mcp_servers.yaml` template | Root level |

**Deliverable:** `uv run python -m api_sec_agent` prints "api-sec-agent ready" and exits.

---

### Phase 2: Pydantic Models (Day 1-2)
> Goal: All data contracts defined and tested

| # | Task | File |
|---|------|------|
| 2.1 | `EndpointInfo`, `EndpointRegistry` | `models/endpoint.py` |
| 2.2 | `WorkflowStep`, `WorkflowSequence` | `models/workflow.py` |
| 2.3 | `OWASPCategory`, `Severity`, `VulnerabilityFinding`, `NoVulnerabilityFound`, `UnableToAssess` | `models/vulnerability.py` |
| 2.4 | `SecurityReport` | `models/report.py` |
| 2.5 | Unit tests — serialize/deserialize round-trips | `tests/test_models.py` |

**Deliverable:** `uv run pytest tests/test_models.py` — all green.

---

### Phase 3: Context Manager (Day 2)
> Goal: Persistent context singleton that all phases use

| # | Task | File |
|---|------|------|
| 3.1 | `ContextManager` class — init, update, summarize, save/load | `context/manager.py` |
| 3.2 | Auto-summarize when context length exceeds `{user_input_ctx_limit}` | `context/manager.py` |
| 3.3 | JSON persistence to `data/context/` | `context/manager.py` |

**Deliverable:** Notebook cell — create context, add 5 entries, verify auto-summarization.

---

### Phase 4: Core Tools (Day 2-4)
> Goal: All CrewAI `BaseTool` subclasses working independently

| # | Task | File | Test Method |
|---|------|------|-------------|
| 4.1 | `BrowserCrawlerTool` — Playwright, captures HAR, filters by base URL domain | `tools/browser_crawler.py` | Notebook: crawl a public site, verify filtered HAR |
| 4.2 | `FfufTool` — wraps `ffuf` via `subprocess.run()`, parses JSON output | `tools/fuzzer.py` | Notebook: fuzz a test target with small wordlist |
| 4.3 | `HttpRequesterTool` — httpx-based, supports all methods, JWT/cookie/API key auth | `tools/http_requester.py` | Notebook: GET/POST against httpbin.org |
| 4.4 | `ReportWriterTool` — Jinja2 templates → Markdown + HTML | `tools/report_writer.py` | Notebook: render a mock SecurityReport |
| 4.5 | Create Jinja2 templates | `templates/report.md.j2`, `templates/report.html.j2` |

**Deliverable:** Each tool works in isolation in the notebook.

---

### Phase 5: MCP Infrastructure (Day 4-5)
> Goal: Built-in MCP server + config-driven client loading

| # | Task | File |
|---|------|------|
| 5.1 | `mcp_servers.yaml` config schema and loader | `mcp_client/config.py` |
| 5.2 | Config loader → returns `list[MCPServerStdio \| MCPServerHTTP \| MCPServerSSE]` | `mcp_client/client.py` |
| 5.3 | Built-in FastMCP server with OWASP test tools | `mcp_server/server.py` |
| 5.4 | CLI command to add/list/remove MCP server configs | `mcp_client/config.py` |
| 5.5 | Verify: start built-in server → connect agent → invoke tool | Notebook |

**Deliverable:** Agent with `mcps=[loaded_servers]` can call `test_bola` from the built-in MCP server.

---

### Phase 6: OWASP Testing Tools (Day 5-6)
> Goal: Built-in BaseTool wrappers for each OWASP category

| # | Task | File |
|---|------|------|
| 6.1 | `BOLATool` — test object-level authorization | `tools/owasp/bola.py` |
| 6.2 | `AuthBypassTool` — test broken authentication | `tools/owasp/auth_bypass.py` |
| 6.3 | `MassAssignmentTool` — test property-level authz | `tools/owasp/mass_assignment.py` |
| 6.4 | `RateLimitTool` — test resource consumption | `tools/owasp/rate_limit.py` |
| 6.5 | `SSRFTool` — test server-side request forgery | `tools/owasp/ssrf.py` |
| 6.6 | `SecurityMisconfigTool` — check headers, CORS, debug endpoints | `tools/owasp/misconfig.py` |

**Deliverable:** Each tool callable from notebook with mock endpoint data.

---

### Phase 7: Agent YAML Config (Day 6-7)
> Goal: All 6 agents and their tasks defined in YAML

| # | Task | File |
|---|------|------|
| 7.1 | Define all agent roles, goals, backstories | `config/agents.yaml` |
| 7.2 | Define all tasks with descriptions, expected outputs, agent refs | `config/tasks.yaml` |

---

### Phase 8: Crew Definitions (Day 7-9)
> Goal: Each crew works end-to-end independently, tested in notebook first

| # | Crew | Key Logic | File |
|---|------|-----------|------|
| 8.1 | `EnumerationCrew` | Runs BrowserCrawlerTool + FfufTool → outputs EndpointRegistry | `crews/enumeration_crew.py` |
| 8.2 | `WorkflowCrew` | Analyzes registry → suggests 3 workflows → human review | `crews/workflow_crew.py` |
| 8.3 | `ContextCrew` | Wraps ContextManager, provides summaries | `crews/context_crew.py` |
| 8.4 | `PrimaryTestingCrew` | Loops workflows, calls LLM with Pydantic output | `crews/primary_testing_crew.py` |
| 8.5 | `SecondaryTestingCrew` | Agent with `tools=[OWASP tools]` + `mcps=[loaded_servers]` | `crews/secondary_testing_crew.py` |
| 8.6 | `ReportingCrew` | Aggregates findings → SecurityReport → render | `crews/reporting_crew.py` |

**Deliverable:** Each crew runs in notebook against mock/test data.

---

### Phase 9: Flow Orchestrator (Day 9-10)
> Goal: Full pipeline wired together with CrewAI Flows

| # | Task | File |
|---|------|------|
| 9.1 | Define `PipelineState` (Pydantic) | `main.py` |
| 9.2 | Wire `APISecurityFlow` with `@start()` and `@listen()` decorators | `main.py` |
| 9.3 | Add CLI argument parsing (`--url`, `--wordlist`, `--ctx-limit`) | `main.py` |
| 9.4 | Integrate ContextManager as cross-cutting concern | `main.py` |

**Deliverable:** `uv run python -m api_sec_agent --url https://target.com` runs full pipeline.

---

### Phase 10: Docker & Polish (Day 10-11)
> Goal: Production-ready Docker setup, error handling, README

| # | Task | File |
|---|------|------|
| 10.1 | Dockerfile with Playwright + ffuf + external tools installed | `Dockerfile` |
| 10.2 | docker-compose.yaml with proper env/volume mounts | `docker-compose.yaml` |
| 10.3 | `setup_tools.sh` script recommending external tool installation | `scripts/setup_tools.sh` |
| 10.4 | Error handling and `rich` progress bars across all crews | Various |
| 10.5 | README with quickstart, config reference, examples | `README.md` |

---

### Phase 11: Integration Testing (Day 11-12)
> Goal: End-to-end test against a known vulnerable API

| # | Task |
|---|------|
| 11.1 | Stand up VAmPI (Vulnerable API) in Docker |
| 11.2 | Run full pipeline: enumerate → workflow → test → report |
| 11.3 | Verify report covers all 10 OWASP categories |
| 11.4 | Verify HAR filtering removes out-of-scope URLs |
| 11.5 | Test MCP server hot-configuration (add/remove at runtime) |

---

## Dependency Graph

```
Phase 1 (Skeleton)
    │
    ├──► Phase 2 (Models)
    │        │
    │        ├──► Phase 3 (Context)
    │        │
    │        └──► Phase 4 (Tools) ──► Phase 6 (OWASP Tools)
    │                                       │
    │                                       ▼
    ├──► Phase 5 (MCP) ──────────────► Phase 8 (Crews)
    │                                       │
    └──► Phase 7 (YAML Config) ────────────┘
                                            │
                                            ▼
                                      Phase 9 (Orchestrator)
                                            │
                                            ▼
                                      Phase 10 (Docker/Polish)
                                            │
                                            ▼
                                      Phase 11 (Integration Test)
```

Phases 2, 3, 4, 5, 7 can run in **parallel** after Phase 1. Phase 8 requires 2-7 complete. Phases 9-11 are sequential.

---

## What to Build First (Next Session)

Start with **Phase 1 + Phase 2** — this gives us a runnable project with all data contracts. Everything else builds on top of these.
