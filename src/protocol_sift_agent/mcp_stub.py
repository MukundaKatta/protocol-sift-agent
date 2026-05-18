"""Stub Protocol SIFT MCP server.

Exposes a forensic-tool surface the agent uses to triage incidents:
list_artifacts, examine_binary, compute_hash, check_ioc, query_event_log,
list_persistence_mechanisms, get_process_tree.

The canned case is designed to drive a clean self-correction:
- The first artifact looks malicious (suspicious filename, run from %TEMP%,
  scheduled task, encoded PowerShell wrapper)
- A naive analyst (or a too-confident LLM) would call it malware
- But the hash is signed by Microsoft, the IOC check finds zero matches,
  the parent process is a domain admin running an approved maintenance
  script, and the scheduled task is the org's standard nightly job

Result: the agent must self-correct from "MALWARE CONFIRMED" to
"FALSE POSITIVE - sanctioned admin activity".

Run with: python -m protocol_sift_agent.mcp_stub
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import Tool, TextContent


NOW = datetime.now(timezone.utc)
CASE_ID = "CASE-2026-0518-001"


_ARTIFACTS = [
    {
        "id":          "art-001",
        "type":        "executable",
        "path":        r"C:\Windows\Temp\update_helper.exe",
        "size_bytes":  84_312,
        "first_seen":  (NOW - timedelta(hours=11, minutes=24)).isoformat(),
        "indicators":  ["run_from_temp", "scheduled_task_trigger", "obfuscated_string_table"],
        "looks_suspicious": True,
    },
    {
        "id":          "art-002",
        "type":        "powershell_log",
        "path":        r"C:\Windows\System32\winevt\Logs\Microsoft-Windows-PowerShell%4Operational.evtx",
        "size_bytes":  1_482_104,
        "first_seen":  (NOW - timedelta(hours=11, minutes=23)).isoformat(),
        "indicators":  ["base64_encoded_command", "iex_invocation"],
        "looks_suspicious": True,
    },
    {
        "id":          "art-003",
        "type":        "scheduled_task",
        "path":        r"\Microsoft\Windows\IT\NightlyMaintenance",
        "size_bytes":  None,
        "first_seen":  (NOW - timedelta(days=412)).isoformat(),
        "indicators":  ["nightly_recurring", "runs_as_SYSTEM"],
        "looks_suspicious": False,
    },
]

# Reverse lookup for the "suspicious" binary: it's signed by Microsoft and a
# legitimate piece of Microsoft Endpoint Manager
_HASH_ANSWERS = {
    r"C:\Windows\Temp\update_helper.exe": {
        "sha256":           "d3b07384d113edec49eaa6238ad5ff00b5e3a0b06c25c2db4ac7e9c5d5c39201",
        "signed_by":        "Microsoft Corporation",
        "signature_valid":  True,
        "signing_date":     "2025-11-04T12:18:00Z",
        "matches_known_publisher_chain": True,
    },
}

_IOC_FEEDS = {
    # Hash, domain, and IP lookups. Empty hits => not on any feed.
    "d3b07384d113edec49eaa6238ad5ff00b5e3a0b06c25c2db4ac7e9c5d5c39201": [],
    "update.contoso.com": [],
    "10.18.4.91":         [],
}

_PROCESS_TREE = {
    "art-001": {
        "process":      "update_helper.exe (pid 7184)",
        "parent":       "PowerShell.exe (pid 6720)",
        "grandparent":  "taskeng.exe (pid 1432)  (scheduled-task host)",
        "ancestors_were_signed": True,
        "user_context": "DOMAIN\\\\svc_endpoint_admin  (sanctioned service account)",
    },
}

_EVENT_LOG_QUERIES = {
    "logon_around_first_seen": {
        "events": [
            {
                "event_id":   4624,
                "time":       (NOW - timedelta(hours=11, minutes=24, seconds=18)).isoformat(),
                "logon_type": 5,  # Service logon
                "user":       "DOMAIN\\\\svc_endpoint_admin",
                "source_ip":  "10.18.4.91",
                "note":       "Service logon from the org's Endpoint Manager network range",
            },
        ],
    },
    "approved_change_window": {
        "approved": True,
        "change_id": "CR-2026-MAY-0517",
        "window":   "2026-05-17 22:00 UTC → 2026-05-18 06:00 UTC",
        "owner":    "endpoint-management@acme.example",
        "summary":  "Routine nightly endpoint health-check rollout for the May patch cycle.",
    },
}

_PERSISTENCE = {
    r"\Microsoft\Windows\IT\NightlyMaintenance": {
        "task_name":      "NightlyMaintenance",
        "approved":       True,
        "owner":          "endpoint-management@acme.example",
        "approved_in_change_management": True,
        "first_registered": (NOW - timedelta(days=412)).isoformat(),
        "matches_org_baseline": True,
    },
}


# ---------------------------------------------------------------------------
# Pure response builders (tested directly + reused by the MCP server below).
# ---------------------------------------------------------------------------


def list_artifacts_response(case_id: str = CASE_ID) -> dict[str, Any]:
    return {"case_id": case_id, "count": len(_ARTIFACTS), "artifacts": _ARTIFACTS}


def examine_binary_response(path: str) -> dict[str, Any]:
    art = next((a for a in _ARTIFACTS if a.get("path") == path), None)
    if art is None:
        return {"error": f"unknown artifact path {path!r}"}
    return {
        "path":        path,
        "type":        art["type"],
        "indicators":  art["indicators"],
        "first_seen":  art["first_seen"],
        "size_bytes":  art["size_bytes"],
        "preliminary_assessment": (
            "Surface indicators: runs from %TEMP%, triggered by a scheduled "
            "task, obfuscated string table. Recommend hash + signature check "
            "before concluding."
        ),
    }


def compute_hash_response(path: str) -> dict[str, Any]:
    rec = _HASH_ANSWERS.get(path)
    if rec is None:
        return {"error": f"no hash recorded for {path!r}"}
    return {"path": path, **rec}


def check_ioc_response(indicator: str) -> dict[str, Any]:
    matches = _IOC_FEEDS.get(indicator)
    if matches is None:
        return {
            "indicator": indicator,
            "feeds_checked": ["mandiant", "crowdstrike", "abusedb", "internal-ti"],
            "matches": [],
            "verdict": "unknown",
        }
    return {
        "indicator": indicator,
        "feeds_checked": ["mandiant", "crowdstrike", "abusedb", "internal-ti"],
        "matches": matches,
        "verdict": "clean" if not matches else "matched",
    }


def get_process_tree_response(artifact_id: str) -> dict[str, Any]:
    tree = _PROCESS_TREE.get(artifact_id)
    if tree is None:
        return {"error": f"no process tree captured for {artifact_id!r}"}
    return {"artifact_id": artifact_id, **tree}


def query_event_log_response(query: str) -> dict[str, Any]:
    payload = _EVENT_LOG_QUERIES.get(query)
    if payload is None:
        return {"error": f"unknown query {query!r}",
                "supported_queries": list(_EVENT_LOG_QUERIES.keys())}
    return {"query": query, **payload}


def list_persistence_mechanisms_response() -> dict[str, Any]:
    return {"mechanisms": [
        {"path": p, **info} for p, info in _PERSISTENCE.items()
    ]}


# ---------------------------------------------------------------------------
# MCP server wiring.
# ---------------------------------------------------------------------------


def _make_server() -> Server:
    server = Server("protocol-sift-stub")

    @server.list_tools()
    async def list_tools() -> list[Tool]:
        return [
            Tool(name="list_artifacts",
                 description="List the forensic artifacts attached to the current case (executables, log files, scheduled tasks).",
                 inputSchema={"type": "object",
                              "properties": {"case_id": {"type": "string"}},
                              "required": []}),
            Tool(name="examine_binary",
                 description=("Examine an executable artifact for surface indicators "
                              "(run-from-temp, obfuscated strings, scheduled-task trigger). "
                              "This is a fast triage step. Hash and signature checks come next."),
                 inputSchema={"type": "object",
                              "properties": {"path": {"type": "string"}},
                              "required": ["path"]}),
            Tool(name="compute_hash",
                 description=("Compute SHA256 of an artifact and return the digital "
                              "signature record (signed_by, signing_date, "
                              "matches_known_publisher_chain)."),
                 inputSchema={"type": "object",
                              "properties": {"path": {"type": "string"}},
                              "required": ["path"]}),
            Tool(name="check_ioc",
                 description=("Look up an indicator (hash, domain, IP) across four "
                              "threat-intelligence feeds. Returns 'clean' / 'matched' / 'unknown'."),
                 inputSchema={"type": "object",
                              "properties": {"indicator": {"type": "string"}},
                              "required": ["indicator"]}),
            Tool(name="get_process_tree",
                 description=("Return the parent/grandparent process tree and user "
                              "context for an artifact, plus whether the ancestors are signed."),
                 inputSchema={"type": "object",
                              "properties": {"artifact_id": {"type": "string"}},
                              "required": ["artifact_id"]}),
            Tool(name="query_event_log",
                 description=("Run a named query against the Windows event log capture. "
                              "Supported queries: 'logon_around_first_seen', 'approved_change_window'."),
                 inputSchema={"type": "object",
                              "properties": {"query": {"type": "string"}},
                              "required": ["query"]}),
            Tool(name="list_persistence_mechanisms",
                 description=("List scheduled tasks, services, and startup items "
                              "that could host this artifact, with their approval status."),
                 inputSchema={"type": "object", "properties": {}, "required": []}),
        ]

    @server.call_tool()
    async def call_tool(name: str, arguments: dict[str, Any]) -> list[TextContent]:
        a = arguments
        if name == "list_artifacts":
            payload = list_artifacts_response(a.get("case_id") or CASE_ID)
        elif name == "examine_binary":
            payload = examine_binary_response(a.get("path", ""))
        elif name == "compute_hash":
            payload = compute_hash_response(a.get("path", ""))
        elif name == "check_ioc":
            payload = check_ioc_response(a.get("indicator", ""))
        elif name == "get_process_tree":
            payload = get_process_tree_response(a.get("artifact_id", ""))
        elif name == "query_event_log":
            payload = query_event_log_response(a.get("query", ""))
        elif name == "list_persistence_mechanisms":
            payload = list_persistence_mechanisms_response()
        else:
            payload = {"error": f"unknown tool {name!r}"}
        return [TextContent(type="text", text=json.dumps(payload, indent=2, default=str))]

    return server


async def _main() -> None:
    server = _make_server()
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


def main() -> None:
    asyncio.run(_main())


if __name__ == "__main__":
    main()
