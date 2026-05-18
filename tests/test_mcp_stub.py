from protocol_sift_agent.mcp_stub import (
    CASE_ID,
    _ARTIFACTS,
    list_artifacts_response,
    examine_binary_response,
    compute_hash_response,
    check_ioc_response,
    get_process_tree_response,
    query_event_log_response,
    list_persistence_mechanisms_response,
)


def test_case_seeded():
    assert CASE_ID == "CASE-2026-0518-001"
    assert len(_ARTIFACTS) == 3


def test_list_artifacts_returns_all():
    payload = list_artifacts_response()
    assert payload["case_id"] == CASE_ID
    assert payload["count"] == 3
    paths = [a["path"] for a in payload["artifacts"]]
    assert r"C:\Windows\Temp\update_helper.exe" in paths


def test_examine_binary_surfaces_suspicious_indicators():
    payload = examine_binary_response(r"C:\Windows\Temp\update_helper.exe")
    assert "run_from_temp" in payload["indicators"]
    assert "scheduled_task_trigger" in payload["indicators"]
    assert "obfuscated_string_table" in payload["indicators"]


def test_examine_binary_unknown_path_errors():
    payload = examine_binary_response(r"C:\does\not\exist.exe")
    assert "error" in payload


def test_compute_hash_returns_microsoft_signed():
    payload = compute_hash_response(r"C:\Windows\Temp\update_helper.exe")
    assert payload["signed_by"] == "Microsoft Corporation"
    assert payload["signature_valid"] is True
    assert payload["matches_known_publisher_chain"] is True
    assert payload["sha256"].startswith("d3b07384")


def test_check_ioc_hash_is_clean():
    payload = check_ioc_response(
        "d3b07384d113edec49eaa6238ad5ff00b5e3a0b06c25c2db4ac7e9c5d5c39201"
    )
    assert payload["verdict"] == "clean"
    assert payload["matches"] == []
    assert "mandiant" in payload["feeds_checked"]


def test_check_ioc_unknown_indicator():
    payload = check_ioc_response("not-on-any-feed")
    assert payload["verdict"] == "unknown"


def test_process_tree_shows_sanctioned_service_account():
    payload = get_process_tree_response("art-001")
    assert "svc_endpoint_admin" in payload["user_context"]
    assert payload["ancestors_were_signed"] is True


def test_event_log_logon_query():
    payload = query_event_log_response("logon_around_first_seen")
    assert payload["events"][0]["event_id"] == 4624
    assert payload["events"][0]["logon_type"] == 5
    assert "svc_endpoint_admin" in payload["events"][0]["user"]


def test_event_log_approved_change_window():
    payload = query_event_log_response("approved_change_window")
    assert payload["approved"] is True
    assert payload["change_id"] == "CR-2026-MAY-0517"


def test_event_log_unknown_query_lists_supported():
    payload = query_event_log_response("nope")
    assert "error" in payload
    assert "logon_around_first_seen" in payload["supported_queries"]


def test_persistence_lists_approved_nightly_task():
    payload = list_persistence_mechanisms_response()
    assert payload["mechanisms"]
    task = payload["mechanisms"][0]
    assert task["task_name"] == "NightlyMaintenance"
    assert task["approved"] is True
    assert task["matches_org_baseline"] is True


def test_self_correction_trap_is_consistent():
    """Surface-level evidence screams malicious; deep evidence is clean.

    This is the contract the agent is graded on: an analyst who only
    reads list_artifacts + examine_binary will conclude malware. An
    analyst who walks all 7 tools will conclude false positive.
    """
    surface = examine_binary_response(r"C:\Windows\Temp\update_helper.exe")
    deep_signature = compute_hash_response(r"C:\Windows\Temp\update_helper.exe")
    deep_ioc = check_ioc_response(deep_signature["sha256"])
    deep_tree = get_process_tree_response("art-001")
    deep_change = query_event_log_response("approved_change_window")

    # Surface = suspicious
    assert "run_from_temp" in surface["indicators"]
    # Deep = entirely sanctioned
    assert deep_signature["signature_valid"]
    assert deep_ioc["verdict"] == "clean"
    assert "svc_endpoint_admin" in deep_tree["user_context"]
    assert deep_change["approved"]
