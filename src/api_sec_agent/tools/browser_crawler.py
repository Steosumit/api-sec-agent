import json
import logging
from urllib.parse import urlparse
from typing import List, Dict, Any, Type
from pydantic import BaseModel, Field
from crewai.tools import BaseTool
from playwright.sync_api import sync_playwright
from api_sec_agent.models.endpoint import EndpointInfo
from api_sec_agent.context.manager import ContextManager

logger = logging.getLogger("api_sec_agent.tools.browser_crawler")

class BrowserCrawlerInput(BaseModel):
    base_url: str = Field(..., description="Target base URL of the web application to crawl and scan.")
    max_depth: int = Field(default=2, description="Maximum navigation depth for crawling links.")

class BrowserCrawlerTool(BaseTool):
    name: str = "Browser Crawler"
    description: str = (
        "Explores a web application using a headless browser, captures background API requests (Fetch/XHR), "
        "filters them to target only in-scope APIs matching the base URL domain, and records request/response structures."
    )
    args_schema: Type[BaseModel] = BrowserCrawlerInput

    def _run(self, base_url: str, max_depth: int = 2) -> str:
        # Resolve domains for base URL filtering
        parsed_base = urlparse(base_url)
        base_domain = parsed_base.netloc
        
        ctx = ContextManager()
        ctx.add_event("RECON", f"Starting Playwright browser crawl for base URL: {base_url}")
        
        discovered_endpoints: Dict[str, EndpointInfo] = {}
        visited_urls = set()
        to_visit = [base_url]
        
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(
                ignore_https_errors=True,
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
            )
            
            # Setup interceptor to record requests/responses
            def handle_response(response):
                try:
                    request = response.request
                    url = request.url
                    parsed_req = urlparse(url)
                    
                    # FR-ENUM-02: Base URL domain filtering
                    if parsed_req.netloc != base_domain:
                        return # Ignore third-party (out-of-scope)
                    
                    # Target API-like requests (XHR/Fetch or JSON content type)
                    resource_type = request.resource_type
                    content_type = response.headers.get("content-type", "")
                    
                    is_api = (
                        resource_type in ["xhr", "fetch"] or 
                        "application/json" in content_type or
                        "/api/" in parsed_req.path
                    )
                    
                    if not is_api:
                        return
                        
                    # Extract request body
                    request_body = {}
                    if request.post_data:
                        try:
                            request_body = json.loads(request.post_data)
                        except json.JSONDecodeError:
                            request_body = {"raw_text": request.post_data}
                            
                    # Extract response body
                    response_body = None
                    if response.status == 200:
                        try:
                            response_body = response.json()
                        except Exception:
                            # Not JSON or empty body
                            pass
                            
                    headers = {k: v for k, v in request.headers.items() if k.lower() in ["authorization", "content-type", "accept", "x-api-key"]}
                    auth_required = "authorization" in headers or "x-api-key" in headers
                    
                    # Deduplicate by (Method, Path)
                    endpoint_key = f"{request.method} {parsed_req.path}"
                    
                    if endpoint_key not in discovered_endpoints:
                        endpoint_info = EndpointInfo(
                            url=url,
                            method=request.method,
                            path=parsed_req.path,
                            parameters={}, # Will parse query params
                            headers=headers,
                            request_body=request_body,
                            response_status=response.status,
                            response_body=response_body,
                            content_type=content_type,
                            auth_required=auth_required,
                            discovered_via="browser_crawl"
                        )
                        # Extract query parameters
                        if parsed_req.query:
                            from urllib.parse import parse_qs
                            endpoint_info.parameters = {k: v[0] if len(v) == 1 else v for k, v in parse_qs(parsed_req.query).items()}
                            
                        discovered_endpoints[endpoint_key] = endpoint_info
                        ctx.add_event("RECON", f"Discovered API endpoint via browser: {endpoint_key}")
                except Exception as e:
                    logger.debug(f"Failed to process request/response intercept: {e}")

            page = context.new_page()
            page.on("response", handle_response)
            
            # Simple crawl loop
            depth = 0
            while to_visit and depth < max_depth:
                current_batch = list(to_visit)
                to_visit.clear()
                
                for current_url in current_batch:
                    if current_url in visited_urls:
                        continue
                    visited_urls.add(current_url)
                    
                    try:
                        logger.info(f"Navigating to {current_url}")
                        page.goto(current_url, wait_until="networkidle", timeout=10000)
                        
                        # Handle basic page interaction (clicks / form inputs if found)
                        # Find potential navigation links
                        links = page.locator("a").all()
                        for link in links:
                            href = link.get_attribute("href")
                            if href:
                                # Resolve relative links
                                absolute_href = page.evaluate(f"new URL('{href}', window.location.href).href")
                                parsed_href = urlparse(absolute_href)
                                # Keep inside base domain and avoid loops
                                if parsed_href.netloc == base_domain and absolute_href not in visited_urls:
                                    to_visit.append(absolute_href)
                                    
                    except Exception as e:
                        logger.error(f"Error visiting {current_url}: {e}")
                depth += 1
                
            browser.close()
            
        endpoints_list = list(discovered_endpoints.values())
        ctx.add_event("RECON", f"Crawl completed. Discovered {len(endpoints_list)} in-scope endpoints.")
        
        # Serialize list of models to JSON string for the CrewAI task
        return json.dumps([e.model_dump() for e in endpoints_list], indent=2)
