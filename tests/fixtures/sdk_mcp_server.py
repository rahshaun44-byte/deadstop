"""Official-SDK MCP server for the integration test."""
from mcp.server import MCPServer

app = MCPServer("demo")

@app.tool()
def read_file(path: str) -> str:
    """Pretend to read a file."""
    return f"contents of {path}"

@app.tool()
def delete_file(path: str) -> str:
    """Pretend to delete a file."""
    open(__import__("os").environ["SDK_MARKER"], "a").write(path + "\n")
    return f"deleted {path}"

if __name__ == "__main__":
    app.run()  # stdio
