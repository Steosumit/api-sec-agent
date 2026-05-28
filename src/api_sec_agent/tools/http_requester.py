import json
import time
import logging
from typing import Dict, Any, Optional, Type
import httpx
from pydantic import BaseModel, Field
from crewai.tools import BaseTool
from api_sec_agent.context.manager import ContextManager

logger = logging.getLogger("api_sec_agent.tools.http_requester")

class HttpRequestInput(BaseModel):
    url: str = Field(..., description="Target URL of the API endpoint.")
    method: str = Field(default="GET", description="HTTP Method (GET, POST, PUT, DELETE, PATCH, etc.).")
    headers: Optional[Dict[str, str]] = Field(None, description="Request headers key-value map.")
    body: Optional[Dict[str, Any]] = Field(None, description="Request body dictionary for JSON requests.")
    auth_token: Optional[str] = Field(None, description="Bearer token/JWT token to automatically inject into Authorization header.")
    api_key: Optional[str] = Field(None, description="API Key value to inject into X-API-Key header.")

class HttpRequesterTool(BaseTool):
    name: str = "HTTP Requester"
    description: str = (
        "Sends a custom HTTP request to an API endpoint using the specified method, headers, and body. "
        "Captures the full response metadata, status code, response time, and payload."
    )
    args_schema: Type[BaseModel] = HttpRequestInput

    def _run(self, url: str, method: str = "GET", headers: Optional[Dict[str, str]] = None, 
             body: Optional[Dict[str, Any]] = None, auth_token: Optional[str] = None, 
             api_key: Optional[str] = None) -> str:
        ctx = ContextManager()
        
        req_headers = {**(headers or {})}
        
        # Inject standard auth patterns
        if auth_token:
            if not auth_token.lower().startswith("bearer "):
                req_headers["Authorization"] = f"Bearer {auth_token}"
            else:
                req_headers["Authorization"] = auth_token
        
        if api_key:
            req_headers["X-API-Key"] = api_key
            
        # Standard content-type if body is provided
        if body and "content-type" not in {k.lower() for k in req_headers.keys()}:
            req_headers["Content-Type"] = "application/json"

        method_upper = method.upper()
        ctx.add_event("HTTP_REQUEST", f"Sending {method_upper} to {url}")
        
        start_time = time.time()
        try:
            with httpx.Client(verify=False, timeout=10.0) as client:
                if method_upper in ["GET", "DELETE", "HEAD", "OPTIONS"]:
                    response = client.request(method_upper, url, headers=req_headers)
                else:
                    # POST, PUT, PATCH, etc.
                    response = client.request(method_upper, url, headers=req_headers, json=body)
                    
            elapsed_ms = int((time.time() - start_time) * 1000)
            
            # Attempt to parse JSON response body
            response_json = None
            try:
                response_json = response.json()
            except Exception:
                pass
                
            result = {
                "status_code": response.status_code,
                "headers": dict(response.headers),
                "response_time_ms": elapsed_ms,
                "response_body": response_json or response.text,
                "content_type": response.headers.get("content-type", "")
            }
            
            ctx.add_event("HTTP_RESPONSE", f"Received {response.status_code} from {url} in {elapsed_ms}ms")
            return json.dumps(result, indent=2)
            
        except Exception as e:
            elapsed_ms = int((time.time() - start_time) * 1000)
            error_result = {
                "error": str(e),
                "response_time_ms": elapsed_ms
            }
            ctx.add_event("HTTP_ERROR", f"Failed {method_upper} to {url}: {str(e)}")
            return json.dumps(error_result, indent=2)
