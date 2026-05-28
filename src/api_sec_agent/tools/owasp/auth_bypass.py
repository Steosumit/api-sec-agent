import json
import logging
from typing import Dict, Any, Optional, Type
import httpx
from pydantic import BaseModel, Field
from crewai.tools import BaseTool
from api_sec_agent.models.vulnerability import OWASPCategory, Severity, VulnerabilityFinding, NoVulnerabilityFound, UnableToAssess
from api_sec_agent.context.manager import ContextManager

logger = logging.getLogger("api_sec_agent.tools.owasp.auth_bypass")

class AuthBypassInput(BaseModel):
    url: str = Field(..., description="Target API endpoint requiring authentication.")
    method: str = Field(default="GET", description="HTTP Method (GET, POST, etc.).")
    headers: Optional[Dict[str, str]] = Field(None, description="Optional baseline request headers.")
    body: Optional[Dict[str, Any]] = Field(None, description="Optional request body.")

class AuthBypassTool(BaseTool):
    name: str = "Auth Bypass Tester"
    description: str = (
        "Tests a target API endpoint for Broken Authentication / Authentication Bypass (API2)."
        "Attempts access with missing, modified, or forged credentials, and header injection."
    )
    args_schema: Type[BaseModel] = AuthBypassInput

    def _run(self, url: str, method: str = "GET", headers: Optional[Dict[str, str]] = None, 
             body: Optional[Dict[str, Any]] = None) -> str:
        ctx = ContextManager()
        ctx.add_event("TESTING", f"Starting Authentication Bypass checks on {url}")
        
        baseline_headers = {**(headers or {})}
        # Remove any existing credentials to set up clean testing
        credentials_keys = ["authorization", "x-api-key", "cookie", "token", "apikey"]
        for key in list(baseline_headers.keys()):
            if key.lower() in credentials_keys:
                del baseline_headers[key]

        bypass_scenarios = [
            {"name": "No Credentials", "headers": baseline_headers},
            {"name": "Invalid JWT/Bearer", "headers": {**baseline_headers, "Authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.invalid_signature"}},
            {"name": "Malformed Authorization Header", "headers": {**baseline_headers, "Authorization": "Token null"}},
            {"name": "Header Injection Bypass (X-Original-URL)", "headers": {**baseline_headers, "X-Original-URL": url, "Authorization": ""}},
            {"name": "Header Injection Bypass (X-Forwarded-For Bypass)", "headers": {**baseline_headers, "X-Forwarded-For": "127.0.0.1"}}
        ]
        
        vulnerable = False
        vulnerable_scenario = None
        evidence_log = []
        
        with httpx.Client(verify=False, timeout=10.0) as client:
            for scenario in bypass_scenarios:
                name = scenario["name"]
                test_headers = scenario["headers"]
                
                try:
                    if method.upper() in ["GET", "DELETE", "HEAD"]:
                        resp = client.request(method.upper(), url, headers=test_headers)
                    else:
                        resp = client.request(method.upper(), url, headers=test_headers, json=body)
                        
                    evidence_log.append(
                        f"Scenario: {name}\n"
                        f"Request Headers: {json.dumps(test_headers)}\n"
                        f"Response Status: {resp.status_code}\n"
                        f"Response Content: {resp.text[:200]}\n"
                    )
                    
                    # Vulnerable condition: Endpoint requires auth but returns 200/201 on unauthenticated access
                    if resp.status_code in [200, 201]:
                        vulnerable = True
                        vulnerable_scenario = name
                        break
                except Exception as e:
                    logger.debug(f"Auth Bypass scenario {name} failed: {e}")

            if vulnerable:
                finding = VulnerabilityFinding(
                    owasp_category=OWASPCategory.API2_BROKEN_AUTH,
                    severity=Severity.HIGH,
                    title="Authentication Bypass / Broken Authentication",
                    description=(
                        f"The API endpoint appears to accept unauthenticated requests. "
                        f"Bypass was successfully accomplished via the '{vulnerable_scenario}' scenario."
                    ),
                    endpoint=f"{method.upper()} {url}",
                    evidence="\n\n".join(evidence_log),
                    reproduction_steps=[
                        f"Send a {method.upper()} request to '{url}'.",
                        f"Apply the modification: '{vulnerable_scenario}'.",
                        f"Observe that the server returns HTTP {resp.status_code} and processes the request."
                    ],
                    remediation=(
                        "Implement strict authentication checks on all private API routes. "
                        "Do not rely on client-provided HTTP headers like X-Original-URL, "
                        "and ensure all incoming requests are authenticated before route handlers are invoked."
                    ),
                    cvss_score=8.5
                )
                ctx.add_event("VULNERABILITY", f"Found Authentication Bypass vulnerability on {method} {url}")
                return json.dumps(finding.model_dump(), indent=2)
            else:
                result = NoVulnerabilityFound(
                    owasp_category=OWASPCategory.API2_BROKEN_AUTH,
                    endpoint=f"{method.upper()} {url}",
                    assessment_summary="All attempted authentication bypass scenarios were correctly rejected (non-200 responses)."
                )
                return json.dumps(result.model_dump(), indent=2)
