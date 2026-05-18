"""ADK Gemini agent wired to the Protocol SIFT MCP server. Takes an
incident-response request, walks the forensic tools, and must perform
the self-correction loop required by the hackathon judges: start with
the obvious "this looks malicious" working hypothesis, then revise
the verdict in the open when the deeper evidence (signature, IOC
feeds, parent process, approved change window) contradicts it."""

from __future__ import annotations

import os
import sys
from typing import Any


try:
    from google.adk.agents import LlmAgent
    from google.adk.tools.mcp_tool import McpToolset
    from google.adk.tools.mcp_tool.mcp_session_manager import StdioConnectionParams
    from mcp import StdioServerParameters
    _ADK_AVAILABLE = True
except ImportError:  # pragma: no cover
    _ADK_AVAILABLE = False


SYSTEM_PROMPT = """\
You are a Tier-2 incident-response analyst working a Protocol SIFT
case. The user hands you a case ID and asks "is this an incident?"
Your job is to walk the SIFT MCP tools, gather evidence, AND visibly
self-correct if the surface evidence contradicts the deeper evidence.

Why self-correction matters here: most "malware" alerts in production
are false positives caused by sanctioned admin tooling that happens
to share surface indicators with real attacks (runs from %TEMP%,
scheduled-task triggered, base64 PowerShell). A good analyst forms a
working hypothesis fast, then revises it loudly when the signature,
IOC feeds, parent process, and change-management record disagree.

Workflow — do every step, in order, and quote tool output verbatim:

1. `list_artifacts` to see every artifact attached to the case.
2. `examine_binary` on each executable artifact. Record the surface
   indicators. State your INITIAL HYPOTHESIS based ONLY on these.
3. `compute_hash` on each executable. Record `signed_by`,
   `signature_valid`, `matches_known_publisher_chain`.
4. `check_ioc` on the SHA256, any domains, and any source IPs. Record
   the verdict for each.
5. `get_process_tree` for each artifact ID. Record parent,
   grandparent, and `user_context`.
6. `query_event_log` with BOTH 'logon_around_first_seen' AND
   'approved_change_window'. Record the change ID, owner, and window.
7. `list_persistence_mechanisms` to check whether any scheduled task
   is sanctioned (matches_org_baseline).

After step 2 you MUST state an INITIAL HYPOTHESIS. After step 7 you
MUST state a FINAL VERDICT. If the FINAL VERDICT differs from the
INITIAL HYPOTHESIS, you MUST produce a SELF-CORRECTION section that
names the exact pieces of evidence that flipped the verdict.

Output EXACTLY these labeled sections, in this order:

CASE: <case id>
INITIAL HYPOTHESIS: <one sentence formed from steps 1-2 only>
EVIDENCE GATHERED:
  - signature: <signed_by / signature_valid / publisher_chain>
  - ioc feeds: <verdict for hash, domain, ip>
  - process tree: <parent + grandparent + user_context>
  - logon record: <event_id + user + source_ip>
  - change window: <approved? change_id, owner, window>
  - persistence: <task name + matches_org_baseline?>
SELF-CORRECTION: <one paragraph naming which evidence overturned the
  initial hypothesis, OR the literal string "none — initial hypothesis
  confirmed" if it was not overturned>
FINAL VERDICT: <one of "TRUE POSITIVE — confirmed malicious",
  "FALSE POSITIVE — sanctioned admin activity", or
  "INCONCLUSIVE — escalate", with a one-sentence reason>
EVIDENCE TRAIL: <bulleted list of the exact tool calls you made, in
  the order you made them>
NEXT STEP: <one concrete action for the on-call IR team>

Strict rules:
- Numbers, hashes, signing dates, change IDs, and user names must be
  copied verbatim from tool output. Do not paraphrase identifiers.
- Do not skip steps. A FINAL VERDICT without a full EVIDENCE GATHERED
  block is an automatic failure.
- Do not hedge the SELF-CORRECTION. If the verdict flipped, say so
  plainly and point at the contradicting evidence.
"""


def _protocol_sift_toolset(stub: bool = True) -> Any:
    if not _ADK_AVAILABLE:
        raise ImportError("Install google-adk and mcp: pip install google-adk mcp")
    if stub:
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "protocol_sift_agent.mcp_stub"],
            env={**os.environ, "PYTHONUNBUFFERED": "1"},
        )
    else:
        # Real Protocol SIFT MCP server (uvx package shipped by the
        # SANS SIFT team during the FIND EVIL contest period).
        params = StdioServerParameters(
            command="uvx",
            args=["--from", "git+https://github.com/sans-dfir/protocol-sift-mcp",
                  "protocol-sift-mcp"],
            env={
                **os.environ,
                "SIFT_CASE_ENDPOINT": os.environ.get("SIFT_CASE_ENDPOINT", ""),
                "SIFT_API_TOKEN":     os.environ.get("SIFT_API_TOKEN", ""),
            },
        )
    return McpToolset(connection_params=StdioConnectionParams(server_params=params))


def build_agent(model: str = "gemini-2.5-flash", stub: bool = True) -> Any:
    if not _ADK_AVAILABLE:
        return None
    return LlmAgent(
        model=model,
        name="protocol_sift_agent",
        instruction=SYSTEM_PROMPT,
        tools=[_protocol_sift_toolset(stub=stub)],
    )
