# Software Requirements Specification (SRS) v1.0
## API Security Testing Agent

**Document Version:** 1.0  
**Date:** 2026-05-28  
**Project:** api-sec-agent  

---

## 1. Introduction

### 1.1 Purpose
This document specifies the software requirements for a multi-agentic system that automates REST API security testing and report generation. The system uses CrewAI for agent orchestration, Playwright for browser-based endpoint discovery, ffuf for directory fuzzing, MCP servers for extensible tool access, and Pydantic for structured LLM outputs.

### 1.2 Scope
The system accepts a base URL, discovers API endpoints, identifies logical workflows, tests each endpoint against the OWASP API Security Top 10 (2023), performs deep agentic testing, and produces a professional security report.

### 1.3 Definitions

| Term | Definition |
|------|-----------|
| **CrewAI** | Python framework (v1.14+) for multi-agent orchestration |
| **MCP** | Model Context Protocol — standard for LLM tool integration |
| **ffuf** | Fast web fuzzer CLI tool for endpoint discovery |
| **OWASP API Top 10** | Industry-standard list of critical API security risks (2023 edition) |
| **HAR** | HTTP Archive format for storing browser network traffic |
| **BOLA** | Broken Object Level Authorization |

### 1.4 Technology Decisions

| Decision | Choice |
|----------|--------|
| Language | Python 3.11+ |
| Package Manager | `uv` |
| Agent Framework | CrewAI v1.14+ with Flows |
| Primary LLM | `gemini-2.5-pro-preview` (Gemini) |
| Supported LLM Providers | Gemini, OpenAI, Anthropic, Ollama, DeepSeek |
| API Type | REST (JSON) only |
| Auth Mechanisms | JWT, Session Cookies, API Keys |
| Browser Automation | Playwright (headless Chromium) |
| Fuzzing | ffuf CLI via `subprocess` |
| Deployment | Docker (production & testing) |

---

## 2. System Architecture

### 2.1 High-Level Pipeline

```
User Input (Base URL)
    │
    ▼
┌─────────────────────┐
│ Phase 1: Enumeration │ ── Playwright browser crawl + ffuf fuzzing
└─────────┬───────────┘
          │ EndpointRegistry
          ▼
┌─────────────────────────┐
│ Phase 2: Workflow ID     │ ── LLM suggests top 3 sequences → user review
└─────────┬───────────────┘
          │ WorkflowSequence[]
          ▼
┌─────────────────────────────┐
│ Phase 3: Context Management  │ ── Runs continuously on every action
└─────────┬───────────────────┘
          │ ApplicationContext (living document)
          ▼
┌──────────────────────────────┐
│ Phase 4: Primary OWASP Test   │ ── Structured Pydantic output per endpoint
└─────────┬────────────────────┘
          │ EndpointAssessment[]
          ▼
┌──────────────────────────────────┐
│ Phase 5: Secondary Agentic Test   │ ── MCP tools + external tools (sqlmap, nuclei, etc.)
└─────────┬────────────────────────┘
          │ DeepFindings[]
          ▼
┌────────────────────────┐
│ Phase 6: Report Gen     │ ── Markdown + HTML security report
└────────────────────────┘
```

### 2.2 Context Management Model

Context is **not** a one-time phase. It is a **persistent, living layer** that updates after every action across all phases:

- Initialized at startup with base URL metadata
- Updated after each endpoint discovery, workflow step, and test execution
- Maintains a rolling summary of application behavior
- Passed as context to every LLM call for consistent reasoning

### 2.3 MCP Client Architecture

The system implements an **agnostic MCP client** supporting:

- **SSE transport** — for remote/network MCP servers
- **Streamable HTTP transport** — for modern remote deployments
- **Stdio transport** — for local MCP server processes

Configuration:
- A `mcp_servers.yaml` config file initializes server connections on startup
- Users can add/remove MCP server configurations at runtime
- The client auto-discovers tools from connected servers

```yaml
# mcp_servers.yaml example
servers:
  - name: "api-security-tester"
    transport: "stdio"
    command: "python"
    args: ["src/api_sec_agent/mcp_server/server.py"]
    
  - name: "external-scanner"
    transport: "sse"
    url: "http://localhost:9000/mcp"
    api_key_env: "SCANNER_API_KEY"
```

---

## 3. Functional Requirements

### 3.1 Enumeration (FR-ENUM)

#### FR-ENUM-01: Browser-Based Endpoint Discovery
- **SHALL** launch headless Chromium via Playwright against the provided base URL
- **SHALL** capture all XHR/Fetch network requests via `page.on("request")` and `page.on("response")`
- **SHALL** navigate links, interact with forms (filling dummy data), and trigger JavaScript-initiated requests
- **SHALL** record full request-response pairs (method, URL, headers, body, status, response body)
- **SHALL** save captured traffic as a HAR file

#### FR-ENUM-02: HAR Base URL Filtering
- **SHALL** filter all captured HAR entries to include **only** those whose URL domain matches the input base URL domain
- **SHALL** discard out-of-scope third-party requests (e.g., analytics, CDN, external APIs)
- Example: Given base URL `www.domain.com`, keep `www.domain.com/login`, discard `www.google.com/api/check`

#### FR-ENUM-03: Fuzzing via ffuf
- **SHALL** invoke the `ffuf` CLI tool using `subprocess.run()` (not manual HTTP code)
- **SHALL** accept either a user-provided custom wordlist path or a SecLists wordlist identifier
- **SHALL** parse ffuf JSON output to extract discovered endpoints
- **SHALL** merge fuzzing results with browser-discovered endpoints, de-duplicating by URL+method

#### FR-ENUM-04: Endpoint Registry
- **SHALL** store all discovered endpoints in a structured `EndpointRegistry` (JSON)
- Each endpoint record **SHALL** include: URL, method, path, parameters, headers, request_body (required field), response_status, response_body, content_type, auth_required, discovered_via

#### FR-ENUM-05: Form Handling
- **SHALL** detect forms requiring mandatory data submission
- **SHALL** generate dummy data for required fields OR prompt the user for input values
- **SHALL** submit forms and record the resulting request-response cycle

---

### 3.2 Workflow Identification (FR-WORK)

#### FR-WORK-01: Workflow Suggestion
- **SHALL** analyze the endpoint registry and identify logical sequences of API calls
- **SHALL** suggest the **top 3** workflow possibilities to the user
- **SHALL** provide rationale for each suggested workflow

#### FR-WORK-02: User Review & Editing
- **SHALL** present workflows to the user for review via CLI interface
- **SHALL** accept user edits (reorder, add, remove steps)
- **SHALL** persist the approved workflow sequences

#### FR-WORK-03: Data Flow Mapping
- **SHALL** identify which response fields from one step feed into the next step's request
- Example: Register → Login (credentials carry forward) → Create Entry (auth token carries forward)

---

### 3.3 Context Management (FR-CTX)

#### FR-CTX-01: Persistent Context Layer
- **SHALL** initialize a context object at pipeline startup
- **SHALL** update context after **every** action (endpoint discovery, workflow step, test execution)
- **SHALL NOT** be a one-time phase — it runs continuously as a cross-cutting concern

#### FR-CTX-02: Application Summary
- **SHALL** maintain a rolling summary describing the application's functionality
- **SHALL** include: discovered features, authentication model, data entities, business logic patterns
- **SHALL** be passed as context to every LLM call for consistent reasoning and trigger summarization is length is more than {user_input_ctx_limit}
---

### 3.4 Primary Endpoint Testing (FR-PRIM)

#### FR-PRIM-01: Workflow-Based Execution
- **SHALL** execute testing by following the approved workflow sequences in order
- **SHALL** maintain session state (tokens, cookies) across workflow steps
- **SHALL** support JWT, session cookie, and API key authentication

#### FR-PRIM-02: OWASP API Top 10 Assessment
- **SHALL** assess each endpoint against all 10 OWASP API Security categories:

| ID | Category |
|----|----------|
| API1:2023 | Broken Object Level Authorization (BOLA) |
| API2:2023 | Broken Authentication |
| API3:2023 | Broken Object Property Level Authorization |
| API4:2023 | Unrestricted Resource Consumption |
| API5:2023 | Broken Function Level Authorization |
| API6:2023 | Unrestricted Access to Sensitive Business Flows |
| API7:2023 | Server Side Request Forgery (SSRF) |
| API8:2023 | Security Misconfiguration |
| API9:2023 | Improper Inventory Management |
| API10:2023 | Unsafe Consumption of APIs |

#### FR-PRIM-03: Structured Output
- **SHALL** return Pydantic-validated structured output for each assessment
- **SHALL** use a Union type with three possible outcomes:
  - `VulnerabilityFinding` — vulnerability confirmed with evidence
  - `NoVulnerabilityFound` — endpoint assessed as secure
  - `UnableToAssess` — insufficient context with justification

---

### 3.5 Secondary Agentic Testing (FR-SEC)

#### FR-SEC-01: MCP-Powered Testing
- **SHALL** receive primary testing results as input
- **SHALL** connect to MCP servers (configured via `mcp_servers.yaml`)
- **SHALL** autonomously select and invoke MCP tools based on findings

#### FR-SEC-02: External Tool Access
- **SHALL** have access to external security tools via MCP or direct invocation:
  - `curl` — custom HTTP requests
  - `sqlmap` — SQL injection testing
  - `nuclei` — vulnerability scanning
  - `nikto` — web server scanning
  - `nmap` — port/service discovery
- **SHALL** recommend installation of these tools during project setup
  **SHALL** add functionality to add new MCP servers

#### FR-SEC-03: Built-in MCP Tools
The bundled MCP server **SHALL** expose at minimum:
- `test_bola` — BOLA testing
- `test_rate_limiting` — resource consumption testing
- `test_auth_bypass` — authentication bypass testing
- `test_mass_assignment` — property-level authorization testing
- `test_ssrf` — SSRF testing
- `send_custom_request` — arbitrary HTTP requests

---

### 3.6 Report Generation (FR-RPT)

#### FR-RPT-01: Report Content
- **SHALL** include: executive summary, scope, methodology, all findings, OWASP coverage matrix, risk summary by severity, remediation recommendations

#### FR-RPT-02: Report Format
- **SHALL** generate reports in Markdown (primary) and HTML (styled)
- **SHALL** follow a standard penetration testing report format

#### FR-RPT-03: OWASP Coverage Matrix
- **SHALL** include a matrix showing assessment status for each OWASP category across all endpoints

---

### 3.7 Agent Configuration (FR-AGENT)

#### FR-AGENT-01: YAML-Based Configuration
- **SHALL** define all agents in `config/agents.yaml` (role, goal, backstory)
- **SHALL** define all tasks in `config/tasks.yaml` (description, expected_output, agent)
- **SHALL** use CrewAI's `@CrewBase` decorator pattern to load YAML configs

#### FR-AGENT-02: Agents Defined

| Agent | Purpose |
|-------|---------|
| Enumerator | Discovers API endpoints via browser crawling and ffuf |
| Workflow Analyzer | Identifies logical API call sequences |
| Context Builder | Maintains persistent application understanding |
| OWASP Tester | Assesses endpoints against OWASP Top 10 |
| Agentic Tester | Deep autonomous testing via MCP tools |
| Report Generator | Compiles findings into professional reports |

---

## 4. Non-Functional Requirements

### 4.1 Security (NFR-SEC)
- **NFR-SEC-01:** Browser crawling **SHALL** run inside Docker containers (both dev and production)
- **NFR-SEC-02:** API keys and credentials **SHALL** be stored in `.env` files, never committed to VCS
- **NFR-SEC-03:** The system **SHALL NOT** perform testing without explicit user confirmation of the target scope

### 4.2 Performance (NFR-PERF)
- **NFR-PERF-01:** Endpoint discovery **SHOULD** complete within 5 minutes for typical web applications
- **NFR-PERF-02:** The system **SHOULD** support concurrent request handling where safe to do so

### 4.3 Usability (NFR-USE)
- **NFR-USE-01:** The system **SHALL** provide a CLI interface for all operations
- **NFR-USE-02:** A web UI is deferred to a later version
- **NFR-USE-03:** The system **SHALL** provide clear progress indicators during long operations

### 4.4 Portability (NFR-PORT)
- **NFR-PORT-01:** The system **SHALL** run on Linux (primary)
- **NFR-PORT-02:** Docker deployment **SHALL** be the recommended installation method

### 4.5 Extensibility (NFR-EXT)
- **NFR-EXT-01:** Users **SHALL** be able to add custom MCP server configurations
- **NFR-EXT-02:** Users **SHALL** be able to provide custom fuzzing wordlists
- **NFR-EXT-03:** The LLM provider **SHALL** be configurable (Gemini, OpenAI, Anthropic, Ollama, DeepSeek)

---

## 5. Data Models

### 5.1 EndpointInfo
```
EndpointInfo:
  url: str                    # Full URL
  method: str                 # HTTP method (GET, POST, PUT, DELETE, etc.)
  path: str                   # Path component (/api/v1/users)
  parameters: dict            # Query/path parameters
  headers: dict               # Observed request headers
  request_body: dict          # Request body (REQUIRED, not optional)
  response_status: int        # HTTP status code
  response_body: dict | None  # Response body (JSON parsed)
  content_type: str           # Content-Type header
  auth_required: bool         # Whether auth was observed
  discovered_via: str         # "browser_crawl" | "fuzzing" | "manual"
```

### 5.2 WorkflowSequence
```
WorkflowStep:
  order: int
  endpoint: EndpointInfo
  purpose: str                # Human description
  depends_on: int | None      # Previous step order
  data_from_previous: dict    # Fields that carry forward

WorkflowSequence:
  name: str
  description: str
  steps: list[WorkflowStep]
  rationale: str
```

### 5.3 Vulnerability Assessment (Union Type)
```
VulnerabilityFinding:
  status: "vulnerable"
  owasp_category: OWASPCategory
  severity: Critical | High | Medium | Low | Informational
  title: str
  description: str
  endpoint: str
  evidence: str
  reproduction_steps: list[str]
  remediation: str
  cvss_score: float (0-10)

NoVulnerabilityFound:
  status: "not_vulnerable"
  owasp_category: OWASPCategory
  endpoint: str
  assessment_summary: str

UnableToAssess:
  status: "unable_to_assess"
  owasp_category: OWASPCategory
  endpoint: str
  justification: str
```

### 5.4 SecurityReport
```
SecurityReport:
  title: str
  target_url: str
  scan_date: datetime
  executive_summary: str
  scope: list[str]
  methodology: str
  findings: list[EndpointAssessment]
  owasp_coverage: dict[OWASPCategory, str]
  risk_summary: dict[Severity, int]
  recommendations: list[str]
```

---

## 6. Project Structure

```
api-sec-agent/
├── docs/
│   ├── ideation.md
│   ├── learning.md
│   └── SRS_1.0.md
├── .env
├── .gitignore
├── pyproject.toml
├── Dockerfile
├── docker-compose.yaml
├── README.md
├── mcp_servers.yaml                # MCP server connection config
│
├── src/
│   └── api_sec_agent/
│       ├── __init__.py
│       ├── main.py                 # CLI entry + CrewAI Flow orchestrator
│       │
│       ├── config/
│       │   ├── agents.yaml
│       │   └── tasks.yaml
│       │
│       ├── models/
│       │   ├── __init__.py
│       │   ├── endpoint.py
│       │   ├── workflow.py
│       │   ├── vulnerability.py
│       │   └── report.py
│       │
│       ├── tools/
│       │   ├── __init__.py
│       │   ├── browser_crawler.py  # Playwright-based discovery
│       │   ├── fuzzer.py           # ffuf CLI via subprocess
│       │   ├── http_requester.py   # httpx-based request tool
│       │   └── report_writer.py    # Jinja2 report renderer
│       │
│       ├── mcp_server/
│       │   ├── __init__.py
│       │   └── server.py           # FastMCP server (inbuild bundled tools)
│       │
│       ├── mcp_client/
│       │   ├── __init__.py
│       │   ├── client.py           # Agnostic MCP client (SSE + HTTP + Stdio)
│       │   └── config.py           # Config loader for mcp_servers.yaml
│       │
│       ├── context/
│       │   ├── __init__.py
│       │   └── manager.py          # Persistent context manager
│       │
│       ├── crews/
│       │   ├── __init__.py
│       │   ├── enumeration_crew.py
│       │   ├── workflow_crew.py
│       │   ├── context_crew.py
│       │   ├── primary_testing_crew.py
│       │   ├── secondary_testing_crew.py
│       │   └── reporting_crew.py
│       │
│       └── data/                   # Runtime data (gitignored)
│           ├── endpoints/
│           ├── workflows/
│           ├── context/
│           ├── findings/
│           └── reports/
│
├── notebooks/
│   └── testing_playground.ipynb    # Interactive testing notebook
│
├── templates/
│   ├── report.md.j2
│   └── report.html.j2
│
└── tests/
    ├── __init__.py
    ├── test_models.py
    ├── test_tools.py
    └── test_crews.py
```

---

## 7. Dependencies

### 7.1 Python Packages
| Package | Purpose |
|---------|---------|
| `crewai[tools]>=1.14` | Agent orchestration |
| `crewai-tools[mcp]` | MCP integration for CrewAI |
| `mcp[cli]` | FastMCP server SDK |
| `playwright` | Browser automation |
| `httpx` | Async HTTP client |
| `pydantic>=2.0` | Structured output models |
| `python-dotenv` | Environment variable loading |
| `rich` | CLI output formatting |
| `jinja2` | Report template rendering |
| `google-genai` | Gemini model access |
| `pyyaml` | YAML config parsing |

### 7.2 External Tools (Recommended Installation)
| Tool | Purpose | Install |
|------|---------|---------|
| `ffuf` | Directory/endpoint fuzzing | `go install github.com/ffuf/ffuf/v2@latest` |
| `sqlmap` | SQL injection testing | `pip install sqlmap` |
| `nuclei` | Vulnerability scanning | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |
| `nikto` | Web server scanning | `apt install nikto` |
| `nmap` | Port/service discovery | `apt install nmap` |
| `curl` | HTTP requests | Pre-installed on most systems |

### 7.3 Infrastructure
| Component | Purpose |
|-----------|---------|
| Docker | Container runtime for sandboxed execution |
| Docker Compose | Multi-service orchestration |

---

## 8. Development Workflow

### 8.1 Notebook-First Approach
- All crew logic **SHALL** first be prototyped and tested in `notebooks/testing_playground.ipynb`
- Once validated, working code is moved to the corresponding crew files in `src/`

### 8.2 Docker-First Testing
- All testing (dev and production) runs inside Docker containers
- `docker-compose.yaml` defines the development environment

---

## 9. Future Scope (Out of SRS v1.0)

- Web-based UI for navigation and report viewing
- GraphQL / SOAP API support
- Plugin system for custom vulnerability checks
