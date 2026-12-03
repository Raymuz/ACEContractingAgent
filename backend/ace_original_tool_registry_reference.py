"""Tool metadata only. Never treats ACE descriptions as implementations."""
from app.contracts import ToolSpec

INTERNAL_TOOLS = (
    ToolSpec(tool_id="ace.audit.inventory", version="0.1.0", category="governance", implementation="local-notebook", verified=True, enabled=False),
    ToolSpec(tool_id="ace.audit.dataset_gate", version="0.1.0", category="governance", implementation="local-notebook", verified=True, enabled=False),
    ToolSpec(tool_id="ace.audit.regulatory_index", version="0.1.0", category="retrieval", implementation="local-notebook", verified=True, enabled=False),
)

class ACEUnavailable(Exception):
    pass

def public_tool_status():
    return [spec.model_dump() for spec in INTERNAL_TOOLS]

def call_tool(tool_id: str, arguments: dict, *, role: str = "anonymous"):
    # No remotely callable tools are permitted until audited, authorized, and integrated.
    raise ACEUnavailable(f"TOOL_DISABLED_OR_NOT_VERIFIED: {tool_id}")
