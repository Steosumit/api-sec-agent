import json
import time
import logging
from typing import Dict, Any, Optional, Type
import httpx
from pydantic import BaseModel, Field
from crewai.tools import BaseTool
from api_sec_agent.models.vulnerability import OWASPCategory, Severity, VulnerabilityFinding, NoVulnerabilityFound, UnableToAssess
from api_sec_agent.context.manager import ContextManager

logger = logging.getLogger("api_sec_agent.tools.owasp.rate_limit")

class RateLimitInput(BaseModel):
    url: str = Field(..., description="Target API endpoint URL to check.")
    method: str = Field(default="GET", description="HTTP Method (GET, POST, etc.).")
    headers: Optional[Dict[str, str]] = Field(None, description="Optional request headers.")
    body: Optional[Dict[str, Any]] = Field(None, description="Optional request body.")
    num_requests: int = Field(default=15, description="Number of sequential requests to send to test rate limits.")

class RateLimitTool(BaseTool):
    name: str = "Rate Limit Tester"
    description: str = (
        "Tests a target API endpoint for Unrestricted Resource Consumption / Lack of Rate Limiting (API4). "
        "Sends a sequence of requests rapidly to check if the server enforces rate limits (HTTP 429)."
    )
    args_schema: Type[BaseModel] = RateLimitInput

    def _run(self, url: str, method: str = "GET", headers: Optional[Dict[str, str]] = None, 
             body: Optional[Dict[str, Any]] = None, num_requests: int = 15) -> str:
        ctx = ContextManager()
        ctx.add_event("TESTING", f"Starting Rate Limit check on {url} (Requests: {num_requests})")
        
        status_codes = []
        start_time = time.time()
        limited = False
        
        with httpx.Client(verify=False, timeout=5.0) as client:
            for i in range(num_requests):
                try:
                    if method.upper() in ["GET", "DELETE", "HEAD"]:
                        resp = client.request(method.upper(), url, headers=headers)
                    else:
                        resp = client.request(method.upper(), url, headers=headers, json=body)
                    
                    status_codes.append(resp.status_code)
                    
                    if resp.status_code == 429:
                        limited = True
                        break
                except Exception as e:
                    logger.debug(f"Request {i} to {url} failed: {e}")
                    status_codes.append(0)

        elapsed = time.time() - start_time
        success_count = sum(1 for c in status_codes if c in [200, 201])
        
        evidence = (
            f"Sent {len(status_codes)} requests in {elapsed:.2f} seconds.\n"
            f"Observed Status Codes: {status_codes}\n"
            f"Rate Limit Triggered: {limited}"
        )

        if not limited and success_count == len(status_codes):
            # No rate limiting observed at all
            finding = VulnerabilityFinding(
                owasp_category=OWASPCategory.API4_RESOURCE,
                severity=Severity.MEDIUM,
                title="Unrestricted Resource Consumption (Lack of Rate Limiting)",
                description=(
                    f"The API endpoint does not enforce rate limits. Sending {num_requests} requests "
                    f"rapidly resulted in all successful responses with no 429 status code or throttling."
                ),
                endpoint=f"{method.upper()} {url}",
                evidence=evidence,
                reproduction_steps=[
                    f"Send multiple sequential {method.upper()} requests to '{url}' in rapid succession.",
                    f"Observe that all requests receive a successful HTTP status code with no client-side delay or 429 response."
                ],
                remediation=(
                    "Implement rate limiting on all API routes, especially public ones. "
                    "Use tools like Redis, API Gateways, or framework middlewares to throttle clients exceeding standard thresholds."
                ),
                cvss_score=5.3
            )
            ctx.add_event("VULNERABILITY", f"Found Lack of Rate Limiting vulnerability on {method} {url}")
            return json.dumps(finding.model_dump(), indent=2)
        else:
            result = NoVulnerabilityFound(
                owasp_category=OWASPCategory.API4_RESOURCE,
                endpoint=f"{method.upper()} {url}",
                assessment_summary=f"Rate limiting or connection throttling was observed (Status codes: {status_codes})."
            )
            return json.dumps(result.model_dump(), indent=2)
