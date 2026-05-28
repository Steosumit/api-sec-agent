import os
import json
import logging
import subprocess
import tempfile
from typing import List, Dict, Any, Type
from urllib.parse import urlparse
from pydantic import BaseModel, Field
from crewai.tools import BaseTool
from api_sec_agent.models.endpoint import EndpointInfo
from api_sec_agent.context.manager import ContextManager

logger = logging.getLogger("api_sec_agent.tools.fuzzer")

class FfufInput(BaseModel):
    base_url: str = Field(..., description="Target base URL to fuzz (e.g., 'https://api.example.com').")
    wordlist_path: str = Field(..., description="Path to the fuzzing wordlist file.")

class FfufTool(BaseTool):
    name: str = "Ffuf Fuzzer"
    description: str = (
        "Runs the fast web fuzzer 'ffuf' against the target base URL using a directory wordlist. "
        "Discovers active REST API endpoints and returns them."
    )
    args_schema: Type[BaseModel] = FfufInput

    def _run(self, base_url: str, wordlist_path: str) -> str:
        ctx = ContextManager()
        ctx.add_event("RECON", f"Starting endpoint fuzzing via ffuf on {base_url} with wordlist: {wordlist_path}")
        
        # Verify wordlist exists
        if not os.path.exists(wordlist_path):
            error_msg = f"Wordlist not found at: {wordlist_path}"
            ctx.add_event("RECON_ERROR", error_msg)
            return json.dumps({"error": error_msg})

        # Ensure base URL format for ffuf (needs /FUZZ at the end if not already present)
        fuzz_url = base_url.rstrip("/") + "/FUZZ"
        parsed_base = urlparse(base_url)
        
        # Create temp file for ffuf output
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp_file:
            output_json_path = tmp_file.name

        try:
            # Build ffuf command line
            # We filter/hide typical 404 responses automatically
            cmd = [
                "ffuf",
                "-u", fuzz_url,
                "-w", wordlist_path,
                "-o", output_json_path,
                "-of", "json",
                "-s"  # Silent mode
            ]
            
            logger.info(f"Running command: {' '.join(cmd)}")
            result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            
            # Read results
            if not os.path.exists(output_json_path) or os.path.getsize(output_json_path) == 0:
                # If command failed or ffuf not installed
                if result.returncode != 0:
                    error_msg = f"ffuf command failed. Ensure ffuf is installed in the path. Error: {result.stderr or 'No output'}"
                    ctx.add_event("RECON_ERROR", error_msg)
                    return json.dumps({"error": error_msg})
                return json.dumps([])

            with open(output_json_path, "r") as f:
                data = json.load(f)

            discovered_endpoints = []
            results = data.get("results", [])
            
            for item in results:
                status = item.get("status", 0)
                # Filter for valid status codes (usually 200, 201, 204, 301, 302, 401, 403)
                if status in [404, 0]:
                    continue
                    
                input_word = item.get("input", {}).get("FUZZ", "")
                url = item.get("url", "")
                parsed_url = urlparse(url)
                
                # Exclude static/resource files if fuzzed
                if any(url.endswith(ext) for ext in [".js", ".css", ".png", ".jpg", ".html", ".svg"]):
                    continue
                
                # Assume GET for fuzzed endpoints
                endpoint = EndpointInfo(
                    url=url,
                    method="GET",
                    path=parsed_url.path,
                    parameters={},
                    headers={},
                    request_body={},
                    response_status=status,
                    response_body=None,
                    content_type=item.get("content-type", "application/json"),
                    auth_required=(status in [401, 403]),
                    discovered_via="fuzzing"
                )
                discovered_endpoints.append(endpoint.model_dump())
            
            ctx.add_event("RECON", f"Fuzzing completed. Discovered {len(discovered_endpoints)} endpoints.")
            return json.dumps(discovered_endpoints, indent=2)

        except FileNotFoundError:
            error_msg = "ffuf binary was not found in system PATH. Please install ffuf or use Browser Crawler instead."
            ctx.add_event("RECON_ERROR", error_msg)
            return json.dumps({"error": error_msg})
        except Exception as e:
            error_msg = f"Fuzzing failed due to exception: {str(e)}"
            ctx.add_event("RECON_ERROR", error_msg)
            return json.dumps({"error": error_msg})
        finally:
            # Clean up temp file
            if os.path.exists(output_json_path):
                os.remove(output_json_path)
