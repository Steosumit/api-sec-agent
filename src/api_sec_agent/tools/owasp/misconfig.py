import json
import logging
from typing import Dict, Any, Optional, Type
import httpx
from pydantic import BaseModel, Field
from crewai.tools import BaseTool
from api_sec_agent.models.vulnerability import OWASPCategory, Severity, VulnerabilityFinding, NoVulnerabilityFound, UnableToAssess
from api_sec_agent.context.manager import ContextManager

logger = logging.getLogger("api_sec_agent.tools.owasp.misconfig")

class MisconfigInput(BaseModel):
    url: str = Field(..., description="Target API endpoint URL to check for misconfigurations.")
    method: str = Field(default="GET", description="HTTP Method (GET, OPTIONS, etc.).")
    headers: Optional[Dict[str, str]] = Field(None, description="Optional request headers.")

class SecurityMisconfigTool(BaseTool):
    name: str = "Security Misconfiguration Tester"
    description: str = (
        "Checks a target API endpoint for Security Misconfigurations (API8), "
        "including missing security headers, verbose technology leakage, and wildcards in CORS policies."
    )
    args_schema: Type[BaseModel] = MisconfigInput

    def _run(self, url: str, method: str = "GET", headers: Optional[Dict[str, str]] = None) -> str:
        ctx = ContextManager()
        ctx.add_event("TESTING", f"Starting Security Misconfiguration check on {url}")
        
        findings = []
        evidence_log = []
        
        with httpx.Client(verify=False, timeout=10.0) as client:
            # 1. Main request to check response headers
            try:
                resp = client.request(method.upper(), url, headers=headers)
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                
                evidence_log.append(
                    f"Main Request: {method.upper()} {url}\n"
                    f"Response Headers: {json.dumps(dict(resp.headers), indent=2)}\n"
                )
                
                # Check 1: Missing security headers
                missing_headers = []
                security_headers = [
                    "x-content-type-options",
                    "x-frame-options",
                    "content-security-policy",
                    "strict-transport-security"
                ]
                for sh in security_headers:
                    if sh not in resp_headers:
                        missing_headers.append(sh)
                        
                if missing_headers:
                    findings.append(f"Missing security headers: {', '.join(missing_headers)}")
                
                # Check 2: Technology disclosures
                tech_headers = ["server", "x-powered-by", "x-aspnet-version"]
                for th in tech_headers:
                    if th in resp_headers:
                        findings.append(f"Technology disclosure in header '{th}': {resp_headers[th]}")

            except Exception as e:
                result = UnableToAssess(
                    owasp_category=OWASPCategory.API8_MISCONFIG,
                    endpoint=f"{method.upper()} {url}",
                    justification=f"Target check failed due to exception: {str(e)}"
                )
                return json.dumps(result.model_dump(), indent=2)

            # 2. CORS Preflight check (OPTIONS)
            try:
                cors_headers = {
                    **(headers or {}),
                    "Origin": "https://malicious-attacker.com",
                    "Access-Control-Request-Method": method.upper()
                }
                cors_resp = client.options(url, headers=cors_headers)
                cors_resp_headers = {k.lower(): v for k, v in cors_resp.headers.items()}
                
                evidence_log.append(
                    f"CORSOPTIONS Request to {url}\n"
                    f"Origin: https://malicious-attacker.com\n"
                    f"Response CORS Headers: {json.dumps({k: v for k, v in cors_resp.headers.items() if k.lower().startswith('access-control-')}, indent=2)}\n"
                )
                
                allow_origin = cors_resp_headers.get("access-control-allow-origin", "")
                allow_creds = cors_resp_headers.get("access-control-allow-credentials", "")
                
                if allow_origin == "*" or allow_origin == "https://malicious-attacker.com":
                    if allow_creds.lower() == "true":
                        findings.append("Permissive CORS policy: Allow-Origin reflects attacker domain with Allow-Credentials enabled.")
                    elif allow_origin == "*":
                        findings.append("Permissive CORS policy: Allow-Origin wildcard (*) configured.")
            except Exception as e:
                logger.debug(f"CORSOPTIONS preflight probe failed: {e}")

        if findings:
            finding = VulnerabilityFinding(
                owasp_category=OWASPCategory.API8_MISCONFIG,
                severity=Severity.LOW,
                title="Security Misconfiguration",
                description=(
                    f"Security misconfigurations were identified on the API. "
                    f"Findings: {'; '.join(findings)}"
                ),
                endpoint=f"{method.upper()} {url}",
                evidence="\n\n".join(evidence_log),
                reproduction_steps=[
                    f"Send a {method.upper()} request to '{url}' and inspect the response headers.",
                    f"Send an OPTIONS preflight request to '{url}' with Origin header set to 'https://malicious-attacker.com' and check Access-Control-Allow-Origin response header."
                ],
                remediation=(
                    "Disable wildcards or reflections in CORS policies unless explicitly required. "
                    "Configure standard HTTP security headers (X-Content-Type-Options: nosniff, "
                    "X-Frame-Options: DENY, Content-Security-Policy, Strict-Transport-Security). "
                    "Remove verbose technology headers such as Server and X-Powered-By."
                ),
                cvss_score=3.7
            )
            ctx.add_event("VULNERABILITY", f"Found Security Misconfigurations on {method} {url}")
            return json.dumps(finding.model_dump(), indent=2)
        else:
            result = NoVulnerabilityFound(
                owasp_category=OWASPCategory.API8_MISCONFIG,
                endpoint=f"{method.upper()} {url}",
                assessment_summary="Security headers are correctly present, CORS policy is restrictive, and server technologies are masked."
            )
            return json.dumps(result.model_dump(), indent=2)
