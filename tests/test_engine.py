"""Unit tests for master SandboxGuardEngine."""

import os
import tempfile
import pytest
from agent_sandbox_guard.engine import SandboxGuardEngine
from agent_sandbox_guard.types import SandboxPolicy, ViolationSeverity


def test_intercept_tool_call_read_file_safe():
    with tempfile.TemporaryDirectory() as tmpdir:
        test_file = os.path.join(tmpdir, "doc.txt")
        with open(test_file, "w") as f:
            f.write("test content")

        policy = SandboxPolicy(allowed_read_roots=[tmpdir])
        engine = SandboxGuardEngine(policy)

        verdict = engine.intercept_tool_call(
            tool_name="read_file",
            arguments={"path": test_file},
            agent_id="agent-007",
        )
        assert verdict.is_allowed is True
        assert verdict.operation == "FILE_READ"
        assert len(verdict.violations) == 0
        assert verdict.audit_id is not None


def test_intercept_tool_call_read_file_forbidden():
    policy = SandboxPolicy()
    engine = SandboxGuardEngine(policy)

    verdict = engine.intercept_tool_call(
        tool_name="read_file",
        arguments={"path": "/etc/shadow"},
        agent_id="agent-007",
    )
    assert verdict.is_allowed is False
    assert any(v.category == "FORBIDDEN_PATH_ACCESS" for v in verdict.violations)


def test_intercept_tool_call_forbidden_command():
    policy = SandboxPolicy()
    engine = SandboxGuardEngine(policy)

    verdict = engine.intercept_tool_call(
        tool_name="bash",
        arguments={"command": "sudo rm -rf /var/log"},
        agent_id="agent-007",
    )
    assert verdict.is_allowed is False
    assert any(v.category == "FORBIDDEN_BINARY_EXECUTION" for v in verdict.violations)


def test_intercept_tool_call_cloud_metadata():
    policy = SandboxPolicy(allow_network=True)
    engine = SandboxGuardEngine(policy)

    verdict = engine.intercept_tool_call(
        tool_name="fetch_url",
        arguments={"url": "http://169.254.169.254/latest/meta-data"},
        agent_id="agent-007",
    )
    assert verdict.is_allowed is False
    assert any(v.category == "CLOUD_METADATA_SSRF_ATTEMPT" for v in verdict.violations)


def test_circuit_breaker_tripping_and_reset():
    policy = SandboxPolicy(max_critical_violations=1)
    engine = SandboxGuardEngine(policy)
    assert engine.is_circuit_breaker_tripped is False

    # Trigger a critical violation
    engine.intercept_tool_call("bash", {"command": "sudo cat /etc/shadow"})
    assert engine.is_circuit_breaker_tripped is True

    # Any subsequent tool calls should be blocked by circuit breaker
    verdict2 = engine.intercept_tool_call("read_file", {"path": "/tmp/harmless.txt"})
    assert verdict2.is_allowed is False
    assert any(v.category == "CIRCUIT_BREAKER_ACTIVE" for v in verdict2.violations)

    # Reset circuit breaker
    engine.reset_circuit_breaker()
    assert engine.is_circuit_breaker_tripped is False


def test_safe_file_read_and_write():
    with tempfile.TemporaryDirectory() as tmpdir:
        policy = SandboxPolicy(
            allowed_read_roots=[tmpdir],
            allowed_write_roots=[tmpdir],
        )
        engine = SandboxGuardEngine(policy)

        target = os.path.join(tmpdir, "test.txt")
        success, violations = engine.safe_write_file(target, "hello world")
        assert success is True
        assert len(violations) == 0

        read_ok, content, read_violations = engine.safe_read_file(target)
        assert read_ok is True
        assert content == "hello world"
        assert len(read_violations) == 0


def test_safe_execute_command():
    policy = SandboxPolicy(allowed_commands=["python3"])
    engine = SandboxGuardEngine(policy)

    success, proc, violations = engine.safe_execute_command("python3 -c \"print('guarded')\"")
    assert success is True
    assert proc is not None
    assert proc.returncode == 0
    assert "guarded" in proc.stdout


def test_audit_summary():
    engine = SandboxGuardEngine()
    engine.intercept_tool_call("read_file", {"path": "/etc/shadow"})
    summary = engine.get_audit_summary()
    assert summary["total_actions_audited"] == 1
    assert summary["actions_blocked"] == 1
    assert summary["total_violations"] >= 1
    assert summary["ledger_integrity_verified"] is True


@pytest.mark.parametrize("tool_name", ["terminal", "run_terminal_cmd", "runTerminalCmd", "shell_exec"])
def test_command_tools_with_rm_or_cat_inside_a_word_are_audited_as_commands(tool_name):
    # "terminal" contains "rm"; it must still be audited as a command tool,
    # not waved through as a delete tool without a path.
    engine = SandboxGuardEngine(SandboxPolicy(enforce_circuit_breaker=False))
    verdict = engine.intercept_tool_call(tool_name, {"command": "sudo cat /etc/shadow"})
    assert verdict.operation == "EXECUTE_COMMAND"
    assert verdict.is_allowed is False
    assert any(v.category == "FORBIDDEN_BINARY_EXECUTION" for v in verdict.violations)


@pytest.mark.parametrize(
    ("tool_name", "operation"),
    [
        ("rm", "FILE_DELETE"),
        ("fs_rm", "FILE_DELETE"),
        ("cat", "FILE_READ"),
        ("catFile", "FILE_READ"),
        ("send_notification", "INSPECT"),
        ("format_document", "INSPECT"),
    ],
)
def test_short_tool_keywords_match_whole_words_only(tool_name, operation):
    engine = SandboxGuardEngine(SandboxPolicy())
    verdict = engine.intercept_tool_call(tool_name, {"message": "hello"})
    assert verdict.operation == operation


@pytest.mark.parametrize("key", ["target_file", "filepath", "filename"])
def test_file_tools_check_every_known_path_argument(key):
    # Cursor style tools name their path argument "target_file"; it must be
    # checked rather than approved because "path" is absent.
    engine = SandboxGuardEngine(SandboxPolicy(enforce_circuit_breaker=False))
    verdict = engine.intercept_tool_call("read_file", {key: "/etc/shadow"})
    assert verdict.is_allowed is False
    assert verdict.target == "/etc/shadow"
    assert any(v.category == "FORBIDDEN_PATH_ACCESS" for v in verdict.violations)


def test_file_tools_check_all_paths_not_only_the_first():
    with tempfile.TemporaryDirectory() as tmpdir:
        harmless = os.path.join(tmpdir, "notes.txt")
        policy = SandboxPolicy(allowed_read_roots=[tmpdir], enforce_circuit_breaker=False)
        engine = SandboxGuardEngine(policy)
        verdict = engine.intercept_tool_call(
            "read_file", {"path": harmless, "file_path": "/etc/shadow"}
        )
        assert verdict.is_allowed is False
        assert verdict.sanitized_args["canonical_path"] == os.path.realpath(harmless)


@pytest.mark.parametrize(
    ("tool_name", "arguments"),
    [
        ("read_file", {"source": "/etc/shadow"}),
        ("write_file", {}),
        ("bash", {"script": "sudo cat /etc/shadow"}),
        ("fetch_url", {"href": "http://169.254.169.254/"}),
    ],
)
def test_tool_calls_without_a_checkable_target_are_refused(tool_name, arguments):
    engine = SandboxGuardEngine(SandboxPolicy(allow_network=True, enforce_circuit_breaker=False))
    verdict = engine.intercept_tool_call(tool_name, arguments)
    assert verdict.is_allowed is False
    assert [v.category for v in verdict.violations] == ["MISSING_TARGET_ARGUMENT"]


@pytest.mark.parametrize("arguments", [["/etc/shadow"], "sudo id", None, 42])
def test_tool_calls_whose_arguments_are_not_an_object_are_refused(arguments):
    # The MCP tool passes whatever JSON the agent sent: an array, a string
    # or null must give a verdict, not an AttributeError.
    engine = SandboxGuardEngine(SandboxPolicy(enforce_circuit_breaker=False))
    verdict = engine.intercept_tool_call("bash", arguments)
    assert verdict.is_allowed is False
    assert [v.category for v in verdict.violations] == ["MALFORMED_ARGUMENTS"]
    assert engine.ledger.records[-1].is_allowed is False


@pytest.mark.parametrize(
    ("tool_name", "arguments"),
    [
        ("read_file", {"path": ["notes.txt", "/etc/shadow"]}),
        ("read_file", {"file_path": ("/etc/shadow",)}),
        ("fetch_url", {"url": ["https://example.com/", "http://169.254.169.254/latest"]}),
    ],
)
def test_every_item_of_a_list_target_is_checked(tool_name, arguments):
    # str() of a list is no path or URL, so the list used to pass unchecked.
    engine = SandboxGuardEngine(SandboxPolicy(allow_network=True, enforce_circuit_breaker=False))
    verdict = engine.intercept_tool_call(tool_name, arguments)
    assert verdict.is_allowed is False
    assert any(
        v.category in ("FORBIDDEN_PATH_ACCESS", "CLOUD_METADATA_SSRF_ATTEMPT") for v in verdict.violations
    )


@pytest.mark.parametrize(
    ("tool_name", "arguments"),
    [
        ("read_file", {"path": {"p": "/etc/shadow"}}),
        ("read_file", {"path": ["/tmp/a", 7]}),
        ("bash", {"command": {"argv": ["sudo", "id"]}}),
        ("bash", {"cmd": 5}),
        ("fetch_url", {"url": {"href": "http://169.254.169.254/"}}),
    ],
)
def test_target_arguments_that_are_not_strings_are_refused(tool_name, arguments):
    engine = SandboxGuardEngine(SandboxPolicy(allow_network=True, enforce_circuit_breaker=False))
    verdict = engine.intercept_tool_call(tool_name, arguments)
    assert verdict.is_allowed is False
    assert [v.category for v in verdict.violations] == ["MALFORMED_ARGUMENTS"]


def test_command_given_as_an_argv_list_is_still_audited():
    engine = SandboxGuardEngine(SandboxPolicy(enforce_circuit_breaker=False))
    assert engine.intercept_tool_call("bash", {"command": ["ls", "-l"]}).is_allowed is True
    verdict = engine.intercept_tool_call("bash", {"command": ["sudo", "id"]})
    assert verdict.is_allowed is False


@pytest.mark.parametrize(
    ("tool_name", "arguments"),
    [
        ("bash", {"command": "ls", "cmd": "sudo id"}),
        ("run_command", {"CommandLine": "ls", "cmd": ["sudo", "id"]}),
        ("fetch_url", {"url": "https://example.com/", "endpoint": "http://169.254.169.254/latest"}),
        ("http_request", {"url": "https://example.com/", "target": ["http://127.0.0.1:8080/admin"]}),
        ("bash", {"command": "ls", "cmd": {"script": "sudo id"}}),
    ],
)
def test_command_and_network_tools_check_every_known_argument(tool_name, arguments):
    # Only the first known key was checked, so a harmless value under it
    # approved a call whose other key the tool might read.
    policy = SandboxPolicy(allow_network=True, allowed_domains=["example.com"], enforce_circuit_breaker=False)
    verdict = SandboxGuardEngine(policy).intercept_tool_call(tool_name, arguments)
    assert verdict.is_allowed is False


def test_first_command_argument_still_gives_the_target_and_argv():
    engine = SandboxGuardEngine(SandboxPolicy(enforce_circuit_breaker=False))
    verdict = engine.intercept_tool_call("bash", {"command": "ls -l", "cmd": "pwd"})
    assert verdict.is_allowed is True
    assert verdict.target == "ls -l"
    assert verdict.sanitized_args["argv"] == ["ls", "-l"]
