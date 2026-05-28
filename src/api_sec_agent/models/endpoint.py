from datetime import datetime
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field

class EndpointInfo(BaseModel):
    url: str = Field(..., description="Full URL of the discovered endpoint")
    method: str = Field(..., description="HTTP Method (GET, POST, PUT, DELETE, etc.)")
    path: str = Field(..., description="Path component of the URL")
    parameters: Dict[str, Any] = Field(default_factory=dict, description="Query/path parameters")
    headers: Dict[str, str] = Field(default_factory=dict, description="Observed request headers")
    request_body: Dict[str, Any] = Field(..., description="Request body payload (REQUIRED)")
    response_status: int = Field(..., description="HTTP response status code observed")
    response_body: Optional[Dict[str, Any]] = Field(None, description="Parsed JSON response body")
    content_type: str = Field(default="application/json", description="Content-Type header observed")
    auth_required: bool = Field(default=False, description="Whether authentication was observed/required")
    discovered_via: str = Field(..., description="Discovery source (e.g., 'browser_crawl', 'fuzzing', 'manual')")

class EndpointRegistry(BaseModel):
    base_url: str = Field(..., description="Target base URL entered for testing")
    endpoints: List[EndpointInfo] = Field(default_factory=list, description="List of discovered endpoints")
    discovered_at: datetime = Field(default_factory=datetime.utcnow, description="Timestamp of when the discovery was completed")
