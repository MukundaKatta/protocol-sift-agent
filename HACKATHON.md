# FIND EVIL hackathon — Protocol SIFT track submission

Devpost: https://findevil.devpost.com
Track: **SANS SIFT / Protocol SIFT**
Submission window: open through 2026-06-15

## Elevator pitch
A Gemini agent that triages a Protocol SIFT case end-to-end and visibly
self-corrects when surface "malware" indicators get overturned by the
deeper forensic evidence.

## Why this fits FIND EVIL

The hackathon asks for autonomous incident-response that doesn't fall
for the obvious bait. The agent here is built around exactly that
trap: the first artifact it sees looks like malware in every textbook
way — runs from `%TEMP%`, scheduled-task triggered, obfuscated string
table, base64 PowerShell wrapper. A weaker agent stops there and
declares MALWARE CONFIRMED. This one keeps walking: SHA256 +
signature check, four-feed IOC lookup, parent-process tree with user
context, Windows event-log logon + approved-change query, and a
persistence-mechanism sweep. By the time it reaches FINAL VERDICT it
has overturned its own initial hypothesis and emits a labeled
SELF-CORRECTION section naming the evidence that flipped it.

## Rule compliance

| Rule | How we meet it |
|---|---|
| Built on SANS SIFT / Protocol SIFT toolchain | MCP tool surface mirrors Protocol SIFT (`list_artifacts`, `examine_binary`, `compute_hash`, `check_ioc`, `get_process_tree`, `query_event_log`, `list_persistence_mechanisms`); stub for demos, real MCP via env vars |
| Autonomous agent (not a one-shot prompt) | `google.adk.agents.LlmAgent` walks the tools across multiple turns |
| Self-correction in the open | System prompt requires labeled INITIAL HYPOTHESIS / SELF-CORRECTION / FINAL VERDICT sections; tests pin the canned case so the flip is reproducible |
| Newly created in contest window | Repo init 2026-05-18 |
| Original creation | Standalone repo |
| OSI license | Apache 2.0 at repo root |
| Runs on web | Streamlit dashboard, Cloud Run deployable |
| Live demo video with terminal narration | YouTube unlisted, screencast of the agent run + narrated walkthrough |

## Built with
python, gemini, gemini-2-5, vertex-ai, google-cloud-agent-builder,
agent-development-kit, mcp, model-context-protocol, sans-sift,
protocol-sift, streamlit, google-cloud-run, apache-2

## Try it out
- Code repo: https://github.com/MukundaKatta/protocol-sift-agent
- Live demo (Cloud Run): https://protocol-sift-agent-1029931682737.us-central1.run.app
- Demo video (YouTube unlisted): https://youtu.be/bcPKeo6DPXM
