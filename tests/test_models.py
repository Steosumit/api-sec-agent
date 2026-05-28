from datetime import datetime
import json
from api_sec_agent.models import (
    EndpointInfo,
    EndpointRegistry,
    WorkflowStep,
    WorkflowSequence,
    OWASPCategory,
    Severity,
    VulnerabilityFinding,
    NoVulnerabilityFound,
    UnableToAssess,
    SecurityReport,
)

def test_endpoint_models():
    endpoint = EndpointInfo(
        url="https://api.example.com/v1/users",
        method="POST",
        path="/v1/users",
        parameters={"role": "admin"},
        headers={"Content-Type": "application/json"},
        request_body={"username": "testuser", "password": "password123"},
        response_status=201,
        response_body={"id": 1, "username": "testuser"},
        content_type="application/json",
        auth_required=True,
        discovered_via="browser_crawl"
    )
    
    # Verify serialization
    data = endpoint.model_dump()
    assert data["method"] == "POST"
    assert data["request_body"]["username"] == "testuser"
    
    # Verify deserialization
    endpoint_two = EndpointInfo(**data)
    assert endpoint_two.url == endpoint.url
    
    # Registry test
    registry = EndpointRegistry(
        base_url="https://api.example.com",
        endpoints=[endpoint],
        discovered_at=datetime.utcnow()
    )
    
    reg_data = registry.model_dump()
    assert len(reg_data["endpoints"]) == 1
    assert reg_data["base_url"] == "https://api.example.com"

def test_workflow_models():
    endpoint = EndpointInfo(
        url="https://api.example.com/v1/login",
        method="POST",
        path="/v1/login",
        request_body={"username": "user", "password": "pass"},
        response_status=200,
        response_body={"token": "abcde"},
        discovered_via="fuzzing"
    )
    
    step = WorkflowStep(
        order=1,
        endpoint=endpoint,
        purpose="Authenticate user",
        depends_on=None,
        data_from_previous={}
    )
    
    sequence = WorkflowSequence(
        name="Auth Flow",
        description="Login to get jwt token",
        steps=[step],
        rationale="Required for authenticated endpoints"
    )
    
    data = sequence.model_dump()
    assert data["steps"][0]["endpoint"]["method"] == "POST"
    assert sequence.name == "Auth Flow"

def test_vulnerability_models():
    finding = VulnerabilityFinding(
        owasp_category=OWASPCategory.API1_BOLA,
        severity=Severity.HIGH,
        title="BOLA in User Profile",
        description="Users can view other user profiles by altering the ID in the URL path.",
        endpoint="GET /v1/users/{id}",
        evidence="GET /v1/users/99 -> HTTP 200 with another user's profile info",
        reproduction_steps=["Login as User A", "Request GET /v1/users/99", "Observe data returned"],
        remediation="Implement proper resource ownership checks before retrieving data.",
        cvss_score=8.5
    )
    
    assert finding.status == "vulnerable"
    assert finding.cvss_score == 8.5
    
    not_vuln = NoVulnerabilityFound(
        owasp_category=OWASPCategory.API2_BROKEN_AUTH,
        endpoint="POST /v1/login",
        assessment_summary="Login endpoint strictly enforces password verification and locks out users after failures."
    )
    assert not_vuln.status == "not_vulnerable"

    unable = UnableToAssess(
        owasp_category=OWASPCategory.API7_SSRF,
        endpoint="GET /v1/status",
        justification="Endpoint requires internal enterprise network connectivity which is out-of-scope for external scanner."
    )
    assert unable.status == "unable_to_assess"
