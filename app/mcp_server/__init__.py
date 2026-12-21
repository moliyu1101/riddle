"""Riddle 1.0 Bidirectional MCP Server (stdio + FastAPI HTTP JSON-RPC 2.0)."""
from app.mcp_server.server import MCP_TOOLS, handle_jsonrpc_message, router

__all__ = ["MCP_TOOLS", "handle_jsonrpc_message", "router"]
