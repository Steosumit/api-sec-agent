import json
import logging
from typing import Dict, Any, Optional, Type
import httpx
from pydantic import BaseModel, Field
from crewai.tools import BaseTool
from api_sec_agent.models.vulnerability import OWASPCategory, Severity, VulnerabilityFinding, NoVulnerabilityFound, UnableToAssess
from api_sec_agent.context.manager import ContextManager

logger = logging.getLogger("api_sec_agent.tools.owasp.ssrf")

class SSRFInput(BaseModel):
    url: str = Field(..., description="Target API URL endpoint (e.g., 'https://api.example.com/v1/fetch_image').")
    method: str = Field(default="GET", description="HTTP Method (GET, POST, etc.).")
    param_name: str = Field(..., description="The query parameter or JSON body property to inject URLs into (e.g., 'url' or 'callback').")
    in_json_body: bool = Field(default=False, description="Whether the parameter resides in the JSON body instead of the query string.")
    headers: Optional[Dict[str, str]] = Field(None, description="Optional request headers.")
    baseline_body: Optional[Dict[str, Any]] = Field(None, description="Baseline request body if in_json_body is True.")

class SSRFTool(BaseTool):
    name: str = "SSRF Tester"
    description: str = (
        "Tests a target API endpoint for Server-Side Request Forgery (SSRF - API7). "
        "Injects local IP loops and metadata URLs into parameters containing remote resource references."
    )
    args_schema: Type[BaseModel] = SSRFInput

    def _run(self, url: str, method: str = "GET", param_name: str = "", in_json_body: bool = False, 
             headers: Optional[Dict[str, str]] = None, baseline_body: Optional[Dict[str, Any]] = None) -> str:
        ctx = ContextManager()
        ctx.add_event("TESTING", f"Starting SSRF check on {url} (Injecting parameter: {param_name})")
        
        # Payloads targeting local/private services and AWS metadata
        ssrf_payloads = [
            "http://127.0.0.1:80",
            "http://localhost:80",
            "http://169.254.169.254/latest/meta-data/", # AWS metadata
            "http://169.254.169.254/metadata/v1/maintenance", # GCP metadata
        ]
        
        vulnerable = False
        vulnerable_payload = None
        evidence_log = []
        
        with httpx.Client(verify=False, timeout=5.0) as client:
            for payload in ssrf_payloads:
                test_url = url
                test_body = {**(baseline_body or {})}
                
                if in_json_body:
                    test_body[param_name] = payload
                else:
                    # Inject in query parameter
                    from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
                    parsed = urlparse(url)
                    query = parse_qs(parsed.query)
                    query[param_name] = [payload]
                    new_query = urlencode(query, doseq=True)
                    test_url = urlunparse(parsed._replace(query=new_query))

                try:
                    if method.upper() in ["GET", "DELETE", "HEAD"]:
                        resp = client.request(method.upper(), test_url, headers=headers)
                    else:
                        resp = client.request(method.upper(), test_url, headers=headers, json=test_body)
                    
                    evidence_log.append(
                        f"Injected Payload: {payload}\n"
                        f"Target URL: {test_url}\n"
                        f"Response Status: {resp.status_code}\n"
                        f"Response Length: {len(resp.text)} bytes\n"
                        f"Response Content: {resp.text[:300]}\n"
                    )
                    
                    # Vulnerable condition: response indicates retrieval of internal system information
                    # e.g., metadata service signature words like 'ami-id', 'instance-id', or local server signatures
                    resp_lower = resp.text.lower()
                    has_metadata = any(sig in resp_lower for sig in ["ami-id", "instance-id", "security-groups", "local-hostname", "iam/security-credentials"])
                    
                    # If status is 200 and it looks like a valid response, or is cloud metadata, it's vulnerable
                    if has_metadata or (resp.status_code == 200 and any(sig in resp_lower for sig in ["localhost", "127.0.0.1", "nginx", "apache", "redis"])):
                        vulnerable = True
                        vulnerable_payload = payload
                        break
                except Exception as e:
                    logger.debug(f"SSRF probe with payload {payload} failed: {e}")

            if vulnerable:
                finding = VulnerabilityFinding(
                    owasp_category=OWASPCategory.API7_SSRF,
                    severity=Severity.HIGH,
                    title="Server-Side Request Forgery (SSRF)",
                    description=(
                        f"The API is vulnerable to SSRF. An attacker can force the server-side application "
                        f"to make requests to internal resources (specifically '{vulnerable_payload}') via the '{param_name}' parameter."
                    ),
                    endpoint=f"{method.upper()} {url}",
                    evidence="\n\n".join(evidence_log),
                    reproduction_steps=[
                        f"Prepare a request to '{url}'.",
                        f"Set the '{param_name}' parameter to the value '{vulnerable_payload}'.",
                        f"Send the request.",
                        f"Observe that the server makes an backend request and returns data/response headers from the internal resource."
                    ],
                    remediation=(
                        "Implement strict input validation on all user-supplied URLs. "
                        "Validate the scheme (only allow https), resolve the domain name, and block any requests to "
                        "private IP address spaces (RFC 1918) or loopback addresses."
                    ),
                    cvss_score=8.6
                )
                ctx.add_event("VULNERABILITY", f"Found SSRF vulnerability on {method} {url}")
                return json.dumps(finding.model_dump(), indent=2)
            else:
                result = NoVulnerabilityFound(
                    owasp_category=OWASPCategory.API7_SSRF,
                    endpoint=f"{method.upper()} {url}",
                    assessment_summary="All attempted local loopback and metadata endpoint injections were correctly blocked, timed out, or ignored."
                )
                return json.dumps(result.model_dump(), indent=2)
