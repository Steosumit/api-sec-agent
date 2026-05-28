import json
import logging
from typing import Dict, Any, Optional, Type
import httpx
from pydantic import BaseModel, Field
from crewai.tools import BaseTool
from api_sec_agent.models.vulnerability import OWASPCategory, Severity, VulnerabilityFinding, NoVulnerabilityFound, UnableToAssess
from api_sec_agent.context.manager import ContextManager

logger = logging.getLogger("api_sec_agent.tools.owasp.bola")

class BOLAInput(BaseModel):
    url: str = Field(..., description="Target API endpoint URL containing resource IDs (e.g., 'https://api.example.com/v1/users/42').")
    method: str = Field(default="GET", description="HTTP Method (GET, PUT, DELETE, etc.).")
    param_name: Optional[str] = Field(None, description="Name of the parameter containing the ID (if in query string).")
    test_ids: str = Field(default="41,43", description="Comma-separated alternative IDs to test for unauthorized access.")
    token_a: Optional[str] = Field(None, description="Authorization token/JWT of User A (the owner of the resource).")
    token_b: Optional[str] = Field(None, description="Authorization token/JWT of User B (unauthorized attacker).")

class BOLATool(BaseTool):
    name: str = "BOLA Tester"
    description: str = (
        "Tests a target API endpoint for Broken Object Level Authorization (BOLA). "
        "Attempts to access another user's resource using alternative IDs and unauthorized tokens."
    )
    args_schema: Type[BaseModel] = BOLAInput

    def _run(self, url: str, method: str = "GET", param_name: Optional[str] = None, 
             test_ids: str = "41,43", token_a: Optional[str] = None, token_b: Optional[str] = None) -> str:
        ctx = ContextManager()
        ctx.add_event("TESTING", f"Starting BOLA check on {url} (Method: {method})")
        
        # Parse test IDs
        ids_to_test = [i.strip() for i in test_ids.split(",") if i.strip()]
        
        headers_a = {}
        headers_b = {}
        if token_a:
            headers_a["Authorization"] = token_a if token_a.lower().startswith("bearer ") else f"Bearer {token_a}"
        if token_b:
            headers_b["Authorization"] = token_b if token_b.lower().startswith("bearer ") else f"Bearer {token_b}"
            
        with httpx.Client(verify=False, timeout=10.0) as client:
            # 1. Establish baseline access with Token A (legitimate user)
            try:
                baseline_resp = client.request(method, url, headers=headers_a)
                if baseline_resp.status_code not in [200, 201]:
                    # If baseline fails, we cannot confidently assess BOLA
                    result = UnableToAssess(
                        owasp_category=OWASPCategory.API1_BOLA,
                        endpoint=f"{method} {url}",
                        justification=f"Baseline request with owner credentials returned status {baseline_resp.status_code} (expected 200/201)."
                    )
                    return json.dumps(result.model_dump(), indent=2)
            except Exception as e:
                result = UnableToAssess(
                    owasp_category=OWASPCategory.API1_BOLA,
                    endpoint=f"{method} {url}",
                    justification=f"Baseline request failed due to connection error: {str(e)}"
                )
                return json.dumps(result.model_dump(), indent=2)

            # 2. Iterate through target test IDs and attempt access using Token B (attacker) or unauthenticated
            vulnerable = False
            vulnerable_id = None
            evidence_log = []
            
            for test_id in ids_to_test:
                # Substitute the ID in path or query parameters
                test_url = url
                # Simple path parameter substitution (e.g. replace '/42' or '/users/42' with target test_id)
                # We find the last numeric or uuid-like path segment and replace it
                parts = url.split("/")
                replaced = False
                for idx in reversed(range(len(parts))):
                    if parts[idx].isdigit() or len(parts[idx]) > 30:  # Matches numeric ID or UUID
                        parts[idx] = test_id
                        test_url = "/".join(parts)
                        replaced = True
                        break
                        
                if not replaced and param_name:
                    # Substitute in query param
                    from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
                    parsed = urlparse(url)
                    query = parse_qs(parsed.query)
                    if param_name in query:
                        query[param_name] = [test_id]
                        new_query = urlencode(query, doseq=True)
                        test_url = urlunparse(parsed._replace(query=new_query))
                        replaced = True

                if not replaced:
                    # Append as path segment
                    test_url = url.rstrip("/") + "/" + test_id
                
                try:
                    # Attack request: User B requests User A's resource ID
                    attack_headers = headers_b if token_b else {}
                    attack_resp = client.request(method, test_url, headers=attack_headers)
                    
                    evidence_log.append(
                        f"Request: {method} {test_url}\n"
                        f"Authorization: {headers_b.get('Authorization', 'None')}\n"
                        f"Response Status: {attack_resp.status_code}\n"
                        f"Response Length: {len(attack_resp.text)} bytes\n"
                        f"Response Content: {attack_resp.text[:300]}"
                    )
                    
                    # Vulnerable condition: Attack request returns 200 OK (access allowed)
                    if attack_resp.status_code in [200, 201]:
                        vulnerable = True
                        vulnerable_id = test_id
                        break
                except Exception as e:
                    logger.debug(f"BOLA probe to {test_url} failed: {e}")

            if vulnerable:
                finding = VulnerabilityFinding(
                    owasp_category=OWASPCategory.API1_BOLA,
                    severity=Severity.HIGH,
                    title="Broken Object Level Authorization (BOLA)",
                    description=(
                        f"The API is vulnerable to BOLA. An attacker can access resources belonging to other users "
                        f"by modifying the resource identifier (e.g., ID '{vulnerable_id}') in the request path or query parameters."
                    ),
                    endpoint=f"{method} {url}",
                    evidence="\n\n".join(evidence_log),
                    reproduction_steps=[
                        f"Perform a baseline request to '{url}' as an authorized owner.",
                        f"Modify the resource identifier parameter or URL path segment to '{vulnerable_id}'.",
                        f"Send the request either unauthenticated or authenticated as a different tenant/user.",
                        f"Observe that the server returns HTTP {attack_resp.status_code} with the requested resource details."
                    ],
                    remediation=(
                        "Implement user-to-resource ownership checks. Every time an ID parameter is parsed, "
                        "validate that the authenticated user has explicit permission to view, edit, or delete the resource."
                    ),
                    cvss_score=8.1
                )
                ctx.add_event("VULNERABILITY", f"Found BOLA vulnerability on {method} {url}")
                return json.dumps(finding.model_dump(), indent=2)
            else:
                result = NoVulnerabilityFound(
                    owasp_category=OWASPCategory.API1_BOLA,
                    endpoint=f"{method} {url}",
                    assessment_summary="Requests to alternative resource IDs using unauthorized tokens were correctly blocked/restricted."
                )
                return json.dumps(result.model_dump(), indent=2)
