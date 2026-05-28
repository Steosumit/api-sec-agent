import json
import logging
from mcp.server.fastmcp import FastMCP

# Import the tools we built
from api_sec_agent.tools.owasp.bola import BOLATool
from api_sec_agent.tools.owasp.auth_bypass import AuthBypassTool
from api_sec_agent.tools.owasp.mass_assignment import MassAssignmentTool
from api_sec_agent.tools.owasp.rate_limit import RateLimitTool
from api_sec_agent.tools.owasp.ssrf import SSRFTool
from api_sec_agent.tools.http_requester import HttpRequesterTool

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("api_sec_agent.mcp_server")

# Create FastMCP server instance
mcp = FastMCP("api-security-tester")

@mcp.tool(name="test_bola", description="Tests an endpoint for Broken Object Level Authorization (BOLA).")
def test_bola(url: str, method: str = "GET", test_ids: str = "41,43", token_a: str = None, token_b: str = None) -> str:
    logger.info(f"MCP invoking test_bola on {url}")
    tool = BOLATool()
    return tool._run(
        url=url,
        method=method,
        test_ids=test_ids,
        token_a=token_a,
        token_b=token_b
    )

@mcp.tool(name="test_rate_limiting", description="Tests rate limits / unrestricted resource consumption.")
def test_rate_limiting(url: str, method: str = "GET", num_requests: int = 15) -> str:
    logger.info(f"MCP invoking test_rate_limiting on {url}")
    tool = RateLimitTool()
    return tool._run(
        url=url,
        method=method,
        num_requests=num_requests
    )

@mcp.tool(name="test_auth_bypass", description="Tests for authentication bypass / broken authentication.")
def test_auth_bypass(url: str, method: str = "GET", headers_json: str = None, body_json: str = None) -> str:
    logger.info(f"MCP invoking test_auth_bypass on {url}")
    headers = json.loads(headers_json) if headers_json else None
    body = json.loads(body_json) if body_json else None
    tool = AuthBypassTool()
    return tool._run(
        url=url,
        method=method,
        headers=headers,
        body=body
    )

@mcp.tool(name="test_mass_assignment", description="Tests for Mass Assignment / BOPLA vulnerabilities.")
def test_mass_assignment(url: str, method: str = "POST", baseline_body_json: str = None) -> str:
    logger.info(f"MCP invoking test_mass_assignment on {url}")
    baseline_body = json.loads(baseline_body_json) if baseline_body_json else {}
    tool = MassAssignmentTool()
    return tool._run(
        url=url,
        method=method,
        baseline_body=baseline_body
    )

@mcp.tool(name="test_ssrf", description="Tests for Server-Side Request Forgery.")
def test_ssrf(url: str, method: str = "GET", param_name: str = "", in_json_body: bool = False) -> str:
    logger.info(f"MCP invoking test_ssrf on {url}")
    tool = SSRFTool()
    return tool._run(
        url=url,
        method=method,
        param_name=param_name,
        in_json_body=in_json_body
    )

@mcp.tool(name="send_custom_request", description="Sends a custom/arbitrary HTTP request and retrieves details.")
def send_custom_request(url: str, method: str = "GET", headers_json: str = None, body_json: str = None, 
                        auth_token: str = None, api_key: str = None) -> str:
    logger.info(f"MCP invoking send_custom_request on {url}")
    headers = json.loads(headers_json) if headers_json else None
    body = json.loads(body_json) if body_json else None
    tool = HttpRequesterTool()
    return tool._run(
        url=url,
        method=method,
        headers=headers,
        body=body,
        auth_token=auth_token,
        api_key=api_key
    )

if __name__ == "__main__":
    mcp.run()
