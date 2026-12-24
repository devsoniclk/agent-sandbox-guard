"""Unit tests for MCP server functions."""

import json
import pytest
from agent_sandbox_guard.mcp_server import create_mcp_server


def test_mcp_server_creation_or_skip():
    try:
        mcp = create_mcp_server()
        assert mcp is not None
    except ImportError:
        pytest.skip("fastmcp is not installed in current environment")


def test_validate_path_inside_and_outside_roots(tmp_path):
    from agent_sandbox_guard.mcp_server import validate_path

    roots = json.dumps([str(tmp_path)])
    inside = json.loads(validate_path(str(tmp_path / "a.txt"), "write", roots))
    outside = json.loads(validate_path("/usr/bin/env", "write", roots))
    assert inside["is_safe"] is True
    assert outside["is_safe"] is False


@pytest.mark.parametrize(
    "roots_json",
    ['"/srv/app"', '{"/srv/app": true}', "/srv/app", "[1]"],
)
def test_validate_path_refuses_roots_that_are_not_a_list_of_paths(roots_json):
    # A JSON string was read one character at a time, so "/" became a root
    # and every path passed; invalid JSON silently dropped the jail.
    from agent_sandbox_guard.mcp_server import validate_path

    result = json.loads(validate_path("/usr/bin/env", "read", roots_json))
    assert result["is_safe"] is False
    assert [v["category"] for v in result["violations"]] == ["MALFORMED_ARGUMENTS"]


def test_validate_path_refuses_an_unknown_mode():
    # An unknown mode such as "raed" used to be judged as a delete.
    from agent_sandbox_guard.mcp_server import validate_path

    result = json.loads(validate_path("notes.txt", "raed"))
    assert result["is_safe"] is False
    assert "Unknown mode 'raed'" in result["violations"][0]["message"]
