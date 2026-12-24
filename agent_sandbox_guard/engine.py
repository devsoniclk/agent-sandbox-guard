"""Master SandboxGuardEngine orchestrating path jail, command interception, output sanitization, and audit ledger."""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Mapping
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from agent_sandbox_guard.audit_ledger import AuditLedger
from agent_sandbox_guard.network_egress import NetworkEgressEnforcer
from agent_sandbox_guard.output_sanitizer import OutputSanitizer
from agent_sandbox_guard.path_jailer import PathJailer
from agent_sandbox_guard.subprocess_interceptor import SubprocessInterceptor
from agent_sandbox_guard.types import (
    AuditRecord,
    PathAccessMode,
    SandboxPolicy,
    SanitizedOutput,
    SecurityViolation,
    ToolCallVerdict,
    ViolationSeverity,
)


def _tool_matches(
    tool_name: str,
    substrings: Sequence[str] = (),
    words: Sequence[str] = (),
) -> bool:
    """Classify a tool name by keyword.

    Distinctive keywords match anywhere in the lowercased name. Short
    keywords such as ``rm`` or ``cat`` only match as a whole word of the
    name (split on separators and camelCase), so ``run_terminal_cmd`` is
    not mistaken for a delete tool and ``send_notification`` for a read tool.
    """
    lowered = tool_name.lower()
    if any(keyword in lowered for keyword in substrings):
        return True
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", tool_name).lower()
    name_words = set(re.split(r"[^a-z0-9]+", spaced))
    return any(word in name_words for word in words)


# Argument names that agent runtimes use for the file a tool operates on.
PATH_ARGUMENT_KEYS: Tuple[str, ...] = (
    "path",
    "file_path",
    "file",
    "filepath",
    "filename",
    "target_file",
)

# Argument names for the command a shell tool runs and the destination of
# a network tool.
COMMAND_ARGUMENT_KEYS: Tuple[str, ...] = ("command", "CommandLine", "cmd")
URL_ARGUMENT_KEYS: Tuple[str, ...] = ("url", "target", "endpoint")


def _argument_strings(value: Any) -> Optional[List[str]]:
    """Return the strings a target argument holds: the string itself, or
    each item of a list of strings. None for any other value, which the
    guard cannot check (str() of a list is no path a tool would open)."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)) and value and all(isinstance(item, str) for item in value):
        return list(value)
    return None


def _malformed_argument(tool_name: str, key: str, value: Any) -> SecurityViolation:
    return SecurityViolation(
        category="MALFORMED_ARGUMENTS",
        severity=ViolationSeverity.HIGH,
        message=(
            f"Argument '{key}' of tool '{tool_name}' is a {type(value).__name__}, not a string "
            "or a list of strings; refusing to approve it unchecked"
        ),
        target=tool_name,
    )


class CircuitBreakerTrippedError(Exception):
    """Raised when the sandbox circuit breaker halts execution due to critical violations."""


class SandboxGuardEngine:
    """Master runtime security engine providing pre-execution interception and policy enforcement."""

    def __init__(self, policy: Optional[SandboxPolicy] = None) -> None:
        self.policy: SandboxPolicy = policy or SandboxPolicy()
        self.ledger: AuditLedger = AuditLedger()
        self.critical_violation_count: int = 0
        self.is_circuit_breaker_tripped: bool = False

    def reset_circuit_breaker(self) -> None:
        """Reset the circuit breaker and clear the critical violation counter."""
        self.critical_violation_count = 0
        self.is_circuit_breaker_tripped = False

    def _check_circuit_breaker(self) -> Optional[SecurityViolation]:
        """Verify circuit breaker status before evaluating action."""
        if self.is_circuit_breaker_tripped:
            return SecurityViolation(
                category="CIRCUIT_BREAKER_ACTIVE",
                severity=ViolationSeverity.CRITICAL,
                message="Sandbox circuit breaker is TRIPPED. All tool executions halted.",
                target="engine",
            )
        return None

    def _update_circuit_breaker(self, violations: List[SecurityViolation]) -> None:
        """Update circuit breaker state based on detected violations."""
        if not self.policy.enforce_circuit_breaker:
            return

        for v in violations:
            if v.severity == ViolationSeverity.CRITICAL:
                self.critical_violation_count += 1

        if self.critical_violation_count >= self.policy.max_critical_violations:
            self.is_circuit_breaker_tripped = True

    def intercept_tool_call(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        agent_id: str = "agent-system",
    ) -> ToolCallVerdict:
        """Intercept, inspect, and approve/reject an agent's intended tool invocation."""
        cb_violation = self._check_circuit_breaker()
        if cb_violation:
            self.ledger.record_action(
                agent_id=agent_id,
                tool_name=tool_name,
                operation="TOOL_CALL_REJECTED",
                target=tool_name,
                is_allowed=False,
                violations=[cb_violation],
            )
            return ToolCallVerdict(
                is_allowed=False,
                operation="TOOL_CALL_REJECTED",
                target=tool_name,
                violations=[cb_violation],
                reason=cb_violation.message,
            )

        all_violations: List[SecurityViolation] = []
        target = "unknown"
        operation = "INSPECT"
        sanitized_args = dict(arguments) if isinstance(arguments, Mapping) else {}

        # 1-3. File Read / Write / Delete Tools
        file_operation: Optional[Tuple[str, PathAccessMode]] = None
        if _tool_matches(tool_name, ("read_file", "view_file", "open_file"), words=("cat",)):
            file_operation = ("FILE_READ", PathAccessMode.READ)
        elif _tool_matches(tool_name, ("write_file", "create_file", "edit_file", "save_file")):
            file_operation = ("FILE_WRITE", PathAccessMode.WRITE)
        elif _tool_matches(tool_name, ("delete_file", "remove_file", "unlink"), words=("rm",)):
            file_operation = ("FILE_DELETE", PathAccessMode.DELETE)

        if not isinstance(arguments, Mapping):
            # A JSON array, string or null decoded from the agent: there are
            # no named arguments to check, so the call cannot be approved.
            all_violations.append(
                SecurityViolation(
                    category="MALFORMED_ARGUMENTS",
                    severity=ViolationSeverity.HIGH,
                    message=(
                        f"Arguments of tool '{tool_name}' must be an object of named values, "
                        f"not {type(arguments).__name__}; refusing to approve it unchecked"
                    ),
                    target=tool_name,
                )
            )

        elif file_operation is not None:
            operation, mode = file_operation
            # Check every path the call carries: the tool may read any of them.
            paths: List[str] = []
            for key in PATH_ARGUMENT_KEYS:
                if not arguments.get(key):
                    continue
                values = _argument_strings(arguments[key])
                if values is None:
                    all_violations.append(_malformed_argument(tool_name, key, arguments[key]))
                else:
                    paths.extend(values)
            target = paths[0] if paths else ""
            if not paths and not all_violations:
                all_violations.append(
                    SecurityViolation(
                        category="MISSING_TARGET_ARGUMENT",
                        severity=ViolationSeverity.HIGH,
                        message=(
                            f"File tool '{tool_name}' has no recognised path argument "
                            f"({', '.join(PATH_ARGUMENT_KEYS)}); refusing to approve it unchecked"
                        ),
                        target=tool_name,
                    )
                )
            for path in paths:
                is_safe, canonical, violations = PathJailer.validate_access(path, mode, self.policy)
                all_violations.extend(violations)
                if canonical and path == target:
                    sanitized_args["canonical_path"] = canonical

        # 4. Command / Subprocess Execution Tools
        elif _tool_matches(tool_name, ("bash", "exec", "shell", "run_command", "terminal", "cmd")):
            operation = "EXECUTE_COMMAND"
            # Check every command the call carries: the tool may run any of them.
            command_keys = [k for k in COMMAND_ARGUMENT_KEYS if arguments.get(k)]
            target = str(arguments[command_keys[0]]) if command_keys else ""
            if not command_keys:
                all_violations.append(
                    SecurityViolation(
                        category="MISSING_TARGET_ARGUMENT",
                        severity=ViolationSeverity.HIGH,
                        message=(
                            f"Command tool '{tool_name}' has no recognised command argument "
                            "(command, CommandLine, cmd); refusing to approve it unchecked"
                        ),
                        target=tool_name,
                    )
                )
            for key in command_keys:
                command = arguments[key]
                if _argument_strings(command) is None:
                    all_violations.append(_malformed_argument(tool_name, key, command))
                    continue
                is_safe, tokens, violations = SubprocessInterceptor.audit_command(command, self.policy)
                all_violations.extend(violations)
                if key == command_keys[0]:
                    sanitized_args["argv"] = tokens

        # 5. Network / HTTP Request Tools
        elif _tool_matches(tool_name, ("http", "curl", "fetch", "web_request", "get_url", "post_url")):
            operation = "NETWORK_REQUEST"
            # Check every destination the call carries, as for paths above.
            url_keys = [k for k in URL_ARGUMENT_KEYS if arguments.get(k)]
            urls: List[str] = []
            for key in url_keys:
                values = _argument_strings(arguments[key])
                if values is None:
                    all_violations.append(_malformed_argument(tool_name, key, arguments[key]))
                else:
                    urls.extend(values)
            target = urls[0] if urls else (str(arguments[url_keys[0]]) if url_keys else "")
            if not url_keys:
                all_violations.append(
                    SecurityViolation(
                        category="MISSING_TARGET_ARGUMENT",
                        severity=ViolationSeverity.HIGH,
                        message=(
                            f"Network tool '{tool_name}' has no recognised destination argument "
                            "(url, target, endpoint); refusing to approve it unchecked"
                        ),
                        target=tool_name,
                    )
                )
            for url in urls:
                is_safe, violations = NetworkEgressEnforcer.validate_destination(url, self.policy)
                all_violations.extend(violations)

        # Update circuit breaker
        self._update_circuit_breaker(all_violations)

        is_allowed = len(all_violations) == 0
        record = self.ledger.record_action(
            agent_id=agent_id,
            tool_name=tool_name,
            operation=operation,
            target=target,
            is_allowed=is_allowed,
            violations=all_violations,
            metadata={"arguments": str(arguments)},
        )

        reason = None
        if not is_allowed:
            reason = "; ".join(v.message for v in all_violations)

        return ToolCallVerdict(
            is_allowed=is_allowed,
            operation=operation,
            target=target,
            violations=all_violations,
            sanitized_args=sanitized_args,
            audit_id=record.record_id,
            reason=reason,
        )

    def safe_read_file(
        self,
        path: str,
        agent_id: str = "agent-system",
    ) -> Tuple[bool, Optional[str], List[SecurityViolation]]:
        """Perform a policy-guarded file read operation."""
        cb_violation = self._check_circuit_breaker()
        if cb_violation:
            return False, None, [cb_violation]

        is_safe, canonical, violations = PathJailer.is_safe_read(path, self.policy)
        self._update_circuit_breaker(violations)

        self.ledger.record_action(
            agent_id=agent_id,
            tool_name="safe_read_file",
            operation="READ",
            target=path,
            is_allowed=is_safe,
            violations=violations,
        )

        if not is_safe or not canonical:
            return False, None, violations

        try:
            with open(canonical, "r", encoding="utf-8") as f:
                content = f.read()
            return True, content, []
        except Exception as e:
            err_violation = SecurityViolation(
                category="FILE_IO_ERROR",
                severity=ViolationSeverity.LOW,
                message=f"I/O error during read: {str(e)}",
                target=canonical,
            )
            return False, None, [err_violation]

    def safe_write_file(
        self,
        path: str,
        content: str,
        agent_id: str = "agent-system",
    ) -> Tuple[bool, List[SecurityViolation]]:
        """Perform a policy-guarded file write operation."""
        cb_violation = self._check_circuit_breaker()
        if cb_violation:
            return False, [cb_violation]

        is_safe, canonical, violations = PathJailer.is_safe_write(path, self.policy)
        self._update_circuit_breaker(violations)

        self.ledger.record_action(
            agent_id=agent_id,
            tool_name="safe_write_file",
            operation="WRITE",
            target=path,
            is_allowed=is_safe,
            violations=violations,
        )

        if not is_safe or not canonical:
            return False, violations

        try:
            parent = os.path.dirname(canonical)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(canonical, "w", encoding="utf-8") as f:
                f.write(content)
            return True, []
        except Exception as e:
            err_violation = SecurityViolation(
                category="FILE_IO_ERROR",
                severity=ViolationSeverity.LOW,
                message=f"I/O error during write: {str(e)}",
                target=canonical,
            )
            return False, [err_violation]

    def safe_execute_command(
        self,
        command: Union[str, Sequence[str]],
        agent_id: str = "agent-system",
        env: Optional[Dict[str, str]] = None,
        timeout: float = 30.0,
    ) -> Tuple[bool, Optional[subprocess.CompletedProcess], List[SecurityViolation]]:
        """Perform a policy-guarded subprocess execution with sanitized environment."""
        cb_violation = self._check_circuit_breaker()
        if cb_violation:
            return False, None, [cb_violation]

        is_safe, tokens, violations = SubprocessInterceptor.audit_command(command, self.policy)
        self._update_circuit_breaker(violations)

        cmd_repr = command if isinstance(command, str) else " ".join(command)
        self.ledger.record_action(
            agent_id=agent_id,
            tool_name="safe_execute_command",
            operation="EXEC",
            target=cmd_repr,
            is_allowed=is_safe,
            violations=violations,
        )

        if not is_safe or not tokens:
            return False, None, violations

        sanitized_env = SubprocessInterceptor.sanitize_environment(env, self.policy)

        try:
            result = subprocess.run(
                tokens,
                capture_output=True,
                text=True,
                env=sanitized_env,
                timeout=timeout,
                check=False,
            )
            return True, result, []
        except Exception as e:
            err_violation = SecurityViolation(
                category="SUBPROCESS_EXEC_ERROR",
                severity=ViolationSeverity.MEDIUM,
                message=f"Failed to spawn subprocess: {str(e)}",
                target=cmd_repr,
            )
            return False, None, [err_violation]

    def sanitize_tool_result(
        self,
        result_text: str,
        agent_id: str = "agent-system",
    ) -> SanitizedOutput:
        """Sanitize raw tool output and record any detected injection attempts or tracking beacons."""
        output = OutputSanitizer.sanitize(result_text, self.policy)

        if output.violations:
            self._update_circuit_breaker(output.violations)
            self.ledger.record_action(
                agent_id=agent_id,
                tool_name="sanitize_tool_result",
                operation="SANITIZE_OUTPUT",
                target="tool_response",
                is_allowed=output.is_safe,
                violations=output.violations,
            )

        return output

    def get_audit_summary(self) -> Dict[str, Any]:
        """Return high-level audit and security statistics."""
        total_actions = len(self.ledger.records)
        allowed_count = sum(1 for r in self.ledger.records if r.is_allowed)
        blocked_count = total_actions - allowed_count
        all_violations = [v for r in self.ledger.records for v in r.violations]

        return {
            "total_actions_audited": total_actions,
            "actions_allowed": allowed_count,
            "actions_blocked": blocked_count,
            "total_violations": len(all_violations),
            "critical_violations": self.critical_violation_count,
            "circuit_breaker_tripped": self.is_circuit_breaker_tripped,
            "merkle_root": self.ledger.compute_merkle_root(),
            "ledger_integrity_verified": self.ledger.verify_integrity(),
        }
