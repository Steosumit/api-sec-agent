import json
import logging
from typing import Dict, Any, Optional, Type
import httpx
from pydantic import BaseModel, Field
from crewai.tools import BaseTool
from api_sec_agent.models.vulnerability import OWASPCategory, Severity, VulnerabilityFinding, NoVulnerabilityFound, UnableToAssess
from api_sec_agent.context.manager import ContextManager

logger = logging.getLogger("api_sec_agent.tools.owasp.mass_assignment")

class MassAssignmentInput(BaseModel):
    url: str = Field(..., description="Target API endpoint URL (usually POST/PUT/PATCH).")
    method: str = Field(default="POST", description="HTTP Method (POST, PUT, PATCH).")
    headers: Optional[Dict[str, str]] = Field(None, description="Optional request headers.")
    baseline_body: Dict[str, Any] = Field(..., description="Baseline/legitimate request body JSON payload.")

class MassAssignmentTool(BaseTool):
    name: str = "Mass Assignment Tester"
    description: str = (
        "Tests a target API endpoint for Broken Object Property Level Authorization / Mass Assignment (API3). "
        "Attempts to inject administrative or state-altering parameters into the body payload."
    )
    args_schema: Type[BaseModel] = MassAssignmentInput

    def _run(self, url: str, method: str = "POST", headers: Optional[Dict[str, str]] = None, 
             baseline_body: Optional[Dict[str, Any]] = None) -> str:
        ctx = ContextManager()
        ctx.add_event("TESTING", f"Starting Mass Assignment checks on {url} (Method: {method})")
        
        if not baseline_body:
            baseline_body = {}
            
        test_payloads = [
            {"is_admin": True},
            {"isAdmin": True},
            {"role": "admin"},
            {"role": "superuser"},
            {"status": "active"},
            {"status": "approved"},
            {"user_type": "admin"},
            {"privileges": ["admin"]}
        ]
        
        vulnerable = False
        vulnerable_param = None
        evidence_log = []
        
        with httpx.Client(verify=False, timeout=10.0) as client:
            for payload in test_payloads:
                # Merge test parameters into baseline body
                modified_body = {**baseline_body, **payload}
                param_name = list(payload.keys())[0]
                
                try:
                    resp = client.request(method.upper(), url, headers=headers, json=modified_body)
                    
                    evidence_log.append(
                        f"Injected: {json.dumps(payload)}\n"
                        f"Response Status: {resp.status_code}\n"
                        f"Response Content: {resp.text[:200]}\n"
                    )
                    
                    # Vulnerable if request succeeds and returns 200/201, and response contains the property (reflecting change)
                    if resp.status_code in [200, 201]:
                        resp_json = {}
                        try:
                            resp_json = resp.json()
                        except Exception:
                            pass
                            
                        # Check if parameter is returned in response with the injected value
                        val = payload[param_name]
                        if param_name in resp_json and resp_json[param_name] == val:
                            vulnerable = True
                            vulnerable_param = param_name
                            break
                except Exception as e:
                    logger.debug(f"Mass Assignment injection for {param_name} failed: {e}")

            if vulnerable:
                finding = VulnerabilityFinding(
                    owasp_category=OWASPCategory.API3_BOPLA,
                    severity=Severity.HIGH,
                    title="Broken Object Property Level Authorization (Mass Assignment)",
                    description=(
                        f"The API is vulnerable to Mass Assignment. An attacker can modify sensitive object properties "
                        f"(specifically '{vulnerable_param}') by injecting them directly into the request body payload."
                    ),
                    endpoint=f"{method.upper()} {url}",
                    evidence="\n\n".join(evidence_log),
                    reproduction_steps=[
                        f"Prepare a valid {method.upper()} request to '{url}'.",
                        f"Add the parameter '{vulnerable_param}' with value '{payload[vulnerable_param]}' to the JSON request body.",
                        f"Send the request.",
                        f"Observe that the server accepts the parameter and reflects the change in the response."
                    ],
                    remediation=(
                        "Implement strict request schema validation. Bind inputs to a specific Data Transfer Object (DTO) "
                        "representing only the fields the user is explicitly allowed to modify, rather than deserializing the raw request directly."
                    ),
                    cvss_score=7.8
                )
                ctx.add_event("VULNERABILITY", f"Found Mass Assignment vulnerability on {method} {url}")
                return json.dumps(finding.model_dump(), indent=2)
            else:
                result = NoVulnerabilityFound(
                    owasp_category=OWASPCategory.API3_BOPLA,
                    endpoint=f"{method.upper()} {url}",
                    assessment_summary="All attempted property injection payloads were either rejected, ignored, or not reflected in the server responses."
                )
                return json.dumps(result.model_dump(), indent=2)
