from datetime import datetime
from typing import List, Dict
from pydantic import BaseModel, Field
from api_sec_agent.models.vulnerability import EndpointAssessment, OWASPCategory, Severity

class SecurityReport(BaseModel):
    title: str = Field(default="REST API Security Assessment Report", description="Title of the report")
    target_url: str = Field(..., description="Target API Base URL scanned")
    scan_date: datetime = Field(default_factory=datetime.utcnow, description="Date and time of the scan")
    executive_summary: str = Field(..., description="High-level overview of findings and security posture")
    scope: List[str] = Field(default_factory=list, description="List of scanned API endpoints")
    methodology: str = Field(..., description="Explanation of how the assessment was conducted")
    findings: List[EndpointAssessment] = Field(default_factory=list, description="List of all assessments (Vulnerable, Secure, Unable to Assess)")
    owasp_coverage: Dict[OWASPCategory, str] = Field(
        default_factory=dict, 
        description="Coverage status mapping for each of the 10 OWASP API categories"
    )
    risk_summary: Dict[Severity, int] = Field(
        default_factory=dict, 
        description="Count of findings categorized by severity"
    )
    recommendations: List[str] = Field(default_factory=list, description="Actionable global security recommendations")
