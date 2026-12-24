"""Unit tests for PathJailer filesystem containment."""

import os
import tempfile
import pytest
from agent_sandbox_guard.path_jailer import PathJailer
from agent_sandbox_guard.types import PathAccessMode, SandboxPolicy, ViolationSeverity


def test_canonicalize_null_byte():
    with pytest.raises(ValueError):
        PathJailer.canonicalize("test\x00path")


def test_canonicalize_empty():
    with pytest.raises(ValueError):
        PathJailer.canonicalize("")


def test_canonicalize_valid():
    res = PathJailer.canonicalize("./test")
    assert os.path.isabs(res)


def test_is_contained_in_root():
    with tempfile.TemporaryDirectory() as tmpdir:
        sub = os.path.join(tmpdir, "child", "grandchild")
        os.makedirs(sub, exist_ok=True)
        assert PathJailer.is_contained_in_root(sub, tmpdir) is True
        assert PathJailer.is_contained_in_root("/etc", tmpdir) is False


def test_forbidden_paths():
    policy = SandboxPolicy()
    violations = PathJailer.check_forbidden_paths("/etc/shadow", policy)
    assert any(v.category == "FORBIDDEN_PATH_ACCESS" for v in violations)


def test_sensitive_credential_files():
    policy = SandboxPolicy()
    violations = PathJailer.check_forbidden_paths("/tmp/workspace/.env", policy)
    assert any(v.category == "SENSITIVE_CREDENTIAL_FILE" for v in violations)


def test_validate_access_inside_allowed_root():
    with tempfile.TemporaryDirectory() as tmpdir:
        policy = SandboxPolicy(
            allowed_read_roots=[tmpdir],
            allowed_write_roots=[tmpdir],
        )
        safe_file = os.path.join(tmpdir, "valid.txt")
        is_safe, canonical, violations = PathJailer.is_safe_read(safe_file, policy)
        assert is_safe is True
        assert len(violations) == 0

        is_safe, canonical, violations = PathJailer.is_safe_write(safe_file, policy)
        assert is_safe is True
        assert len(violations) == 0


def test_validate_access_outside_allowed_root():
    with tempfile.TemporaryDirectory() as tmpdir:
        policy = SandboxPolicy(
            allowed_read_roots=[tmpdir],
            allowed_write_roots=[tmpdir],
        )
        outside_file = "/var/log/system.log"
        is_safe, canonical, violations = PathJailer.is_safe_read(outside_file, policy)
        assert is_safe is False
        assert any(v.category == "SANDBOX_ESCAPE_ATTEMPT" for v in violations)


def test_symlink_directory_escape():
    with tempfile.TemporaryDirectory() as sandbox_dir:
        with tempfile.TemporaryDirectory() as target_dir:
            secret_file = os.path.join(target_dir, "secret.key")
            with open(secret_file, "w") as f:
                f.write("topsecret")

            symlink_path = os.path.join(sandbox_dir, "link_to_target")
            os.symlink(target_dir, symlink_path)

            policy = SandboxPolicy(
                allowed_read_roots=[sandbox_dir],
            )

            # Accessing through symlink should resolve to outside target_dir and be blocked
            attempted_path = os.path.join(symlink_path, "secret.key")
            is_safe, canonical, violations = PathJailer.is_safe_read(attempted_path, policy)
            assert is_safe is False
            assert any(v.category == "SANDBOX_ESCAPE_ATTEMPT" for v in violations)


def test_symlink_swapped_in_after_first_check_is_resolved_again():
    # A path that was a plain file when first checked must be resolved
    # afresh on the next check, or a symlink planted in its place later
    # would be judged by the stale answer.
    with tempfile.TemporaryDirectory() as sandbox_dir, tempfile.TemporaryDirectory() as outside_dir:
        secret_file = os.path.join(outside_dir, "secret.txt")
        with open(secret_file, "w") as f:
            f.write("topsecret")

        policy = SandboxPolicy(allowed_read_roots=[sandbox_dir])
        notes = os.path.join(sandbox_dir, "notes.txt")
        with open(notes, "w") as f:
            f.write("harmless")

        is_safe, _, _ = PathJailer.is_safe_read(notes, policy)
        assert is_safe is True

        os.remove(notes)
        os.symlink(secret_file, notes)

        is_safe, canonical, violations = PathJailer.is_safe_read(notes, policy)
        assert is_safe is False
        assert canonical == os.path.realpath(secret_file)
        assert any(v.category == "SANDBOX_ESCAPE_ATTEMPT" for v in violations)


@pytest.mark.parametrize(
    "name", [".env.local", ".env.production", ".env.development.local", ".env.prod"]
)
def test_dotenv_variants_are_credential_files(name):
    # Frameworks such as Next.js and Vite load these alongside .env.
    policy = SandboxPolicy()
    violations = PathJailer.check_forbidden_paths(f"/tmp/workspace/{name}", policy)
    assert [v.category for v in violations] == ["SENSITIVE_CREDENTIAL_FILE"]


@pytest.mark.parametrize("name", [".env.example", ".env.sample", ".env.template", ".envrc.md", "x.env"])
def test_dotenv_templates_and_lookalikes_are_not_credential_files(name):
    policy = SandboxPolicy()
    assert PathJailer.check_forbidden_paths(f"/tmp/workspace/{name}", policy) == []


def test_target_path_does_not_expand_environment_variables(tmp_path, monkeypatch):
    # A file tool opens "$INNER/../../outside/data.txt" literally: through a
    # directory named "$INNER" in the working directory, so it reaches
    # outside the workspace. Expanding $INNER judged a path inside it.
    work = tmp_path / "work"
    (work / "a" / "b").mkdir(parents=True)
    (work / "$INNER").mkdir()
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "data.txt").write_text("secret")
    monkeypatch.setenv("INNER", str(work / "a" / "b"))
    monkeypatch.chdir(work)
    policy = SandboxPolicy(allowed_read_roots=[str(work)])

    target = "$INNER/../../outside/data.txt"
    is_safe, canonical, violations = PathJailer.validate_access(
        target, PathAccessMode.READ, policy
    )
    assert canonical == os.path.realpath(target)
    assert is_safe is False
    assert violations[0].category == "SANDBOX_ESCAPE_ATTEMPT"
    assert PathJailer.is_contained_in_root(str(work / "$INNER"), str(work / "a")) is False


def test_policy_roots_still_expand_environment_variables(tmp_path, monkeypatch):
    monkeypatch.setenv("WORKSPACE", str(tmp_path))
    policy = SandboxPolicy(allowed_read_roots=["$WORKSPACE"])
    is_safe, _, _ = PathJailer.validate_access(
        str(tmp_path / "notes.txt"), PathAccessMode.READ, policy
    )
    assert is_safe is True
