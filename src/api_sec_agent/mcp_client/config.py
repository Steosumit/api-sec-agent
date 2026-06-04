import os
import yaml
import logging
from typing import List, Dict, Any, Union
from crewai.mcp import MCPServerStdio, MCPServerHTTP, MCPServerSSE
from api_sec_agent.context.manager import ContextManager
from crewai_tools import MCPServerAdapter

logger = logging.getLogger("api_sec_agent.mcp_client.config")

CONFIG_PATH = "mcp_servers.yaml"

def load_mcp_raw_config(config_path: str = CONFIG_PATH) -> Dict[str, Any]:
    """Load the raw mcp_servers.yaml configuration."""
    if not os.path.exists(config_path):
        logger.warning(f"MCP configuration file {config_path} not found. Returning empty list.")
        return {"servers": []}
    
    try:
        with open(config_path, "r") as f:
            data = yaml.safe_load(f)
            return data if data else {"servers": []}
    except Exception as e:
        logger.error(f"Failed to parse MCP configuration file: {e}")
        return {"servers": []}

def save_mcp_raw_config(config: Dict[str, Any], config_path: str = CONFIG_PATH):
    """Save the raw configurations back to the mcp_servers.yaml file."""
    try:
        with open(config_path, "w") as f:
            yaml.safe_dump(config, f, default_flow_style=False)
    except Exception as e:
        logger.error(f"Failed to save MCP configuration file: {e}")

def load_mcp_servers(config_path: str = CONFIG_PATH) -> List[Union[MCPServerStdio, MCPServerHTTP, MCPServerSSE]]:
    """Loads all configured MCP servers and converts them into CrewAI MCPServer objects."""
    raw_config = load_mcp_raw_config(config_path)
    servers = raw_config.get("servers", [])
    mcp_instances = []
    ctx = ContextManager()
    
    for server in servers:
        name = server.get("name")
        transport = server.get("transport", "stdio").lower()
        
        try:
            if transport == "stdio":
                command = server.get("command")
                args = server.get("args", [])
                env = server.get("env", {})
                
                # Setup pythonpath or relevant env if command is python
                if command == "python" and "PYTHONPATH" not in env:
                    env["PYTHONPATH"] = "src"

                inst = MCPServerStdio(
                    command=command,
                    args=args,
                    env=env,
                    cache_tools_list=True
                )
                mcp_instances.append(inst)
                logger.info(f"Loaded Stdio MCP server: {name}")
                
            elif transport == "http" or transport == "streamable-http":
                url = server.get("url")
                headers = server.get("headers", {})
                
                inst = MCPServerHTTP(
                    url=url,
                    headers=headers,
                    cache_tools_list=True
                )
                mcp_instances.append(inst)
                logger.info(f"Loaded HTTP MCP server: {name} at {url}")
                
            elif transport == "sse":
                url = server.get("url")
                headers = server.get("headers", {})
                
                inst = MCPServerSSE(
                    url=url,
                    headers=headers,
                    cache_tools_list=True
                )
                mcp_instances.append(inst)
                logger.info(f"Loaded SSE MCP server: {name} at {url}")
            else:
                logger.warning(f"Unsupported MCP transport type '{transport}' for server '{name}'. Skipping.")
        except Exception as e:
            error_msg = f"Failed to instantiate MCP server '{name}': {e}"
            logger.error(error_msg)
            ctx.add_event("MCP_ERROR", error_msg)
            
    return mcp_instances

# CLI helpers for adding/removing servers dynamically
def add_mcp_server(server_data: Dict[str, Any], config_path: str = CONFIG_PATH) -> bool:
    raw_config = load_mcp_raw_config(config_path)
    servers = raw_config.setdefault("servers", [])
    
    # Check for duplicates
    for s in servers:
        if s.get("name") == server_data.get("name"):
            logger.warning(f"Server with name {server_data.get('name')} already exists.")
            return False
            
    servers.append(server_data)
    save_mcp_raw_config(raw_config, config_path)
    logger.info(f"Added new MCP server: {server_data.get('name')}")
    return True

def remove_mcp_server(name: str, config_path: str = CONFIG_PATH) -> bool:
    raw_config = load_mcp_raw_config(config_path)
    servers = raw_config.get("servers", [])
    
    new_servers = [s for s in servers if s.get("name") != name]
    if len(new_servers) == len(servers):
        logger.warning(f"No server with name {name} found to remove.")
        return False
        
    raw_config["servers"] = new_servers
    save_mcp_raw_config(raw_config, config_path)
    logger.info(f"Removed MCP server: {name}")
    return True

def list_tool_information(mcp_client_instances: list):
    tools_list = {}
    for mcp_client in mcp_client_instances:
        with MCPServerAdapter(mcp_client) as tools:
            tools = [tool.name for tool in tools]
            tools_list[mcp_client] = tools
    
    return tools_list