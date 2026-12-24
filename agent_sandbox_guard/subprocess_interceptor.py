"""Subprocess command interceptor, reverse-shell analyzer, and environment sanitizer."""

from __future__ import annotations

import os
import re
import shlex
from collections import deque
from typing import Dict, List, Optional, Sequence, Tuple, Union

from agent_sandbox_guard.types import (
    SandboxPolicy,
    SecurityViolation,
    ViolationSeverity,
)

# Words that may precede the real command in a shell line without being it.
_SHELL_PREFIX_WORDS = frozenset(
    {"!", "{", "}", "if", "then", "else", "elif", "fi", "do", "done", "while", "until", "esac"}
)

# Options of "time" that take a separate value. bash's time keyword takes
# -p and "--"; /usr/bin/time, which other shells run, also takes these.
_TIME_VALUE_OPTIONS = frozenset({"-f", "--format", "-o", "--output"})

# Keywords whose words up to the next separator are names and values, not
# a command: "for i in a b", "select x in a b", "case $x in a".
_NON_COMMAND_KEYWORDS = frozenset({"for", "select", "case"})

# Commands that run another command given as their arguments, mapped to
# their options that take a separate value.
_COMMAND_WRAPPERS = {
    "env": frozenset({"-u", "--unset", "-C", "--chdir"}),
    "command": frozenset(),
    "exec": frozenset({"-a"}),
    "builtin": frozenset(),
    "nohup": frozenset(),
    "nice": frozenset({"-n", "--adjustment"}),
    "timeout": frozenset({"-s", "--signal", "-k", "--kill-after"}),
    "setsid": frozenset(),
    "stdbuf": frozenset({"-i", "-o", "-e"}),
    "xargs": frozenset({"-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a"}),
    "coproc": frozenset(),
}

_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "fish"})
# Long options of a shell that take the next word as their value.
_SHELL_LONG_VALUE_OPTIONS = frozenset({"--rcfile", "--init-file"})

_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_NUMBER_RE = re.compile(r"^-?\d+(?:\.\d+)?[smhd]?$")
# A redirection word such as ">", "2>", ">>out" or "2>&1".
_REDIRECTION_RE = re.compile(r"^(?:\d*|&)(?:<<?<?|>>?|<>|>&|<&|>\|)")
# Stands in for a $(...) or backtick substitution inside the enclosing command.
_SUBSTITUTION = "__substitution__"
# Stack kinds for $((...)) arithmetic expansion and the (( ... )) command.
_ARITHMETIC = ("$((", "((")


def _is_arithmetic(line: str, start: int) -> bool:
    """True when the "((" at line[start] opens an arithmetic expression.

    Like bash, "((" is arithmetic only when the parenthesis that brings
    the depth back to zero is followed by a second ")". Otherwise, as in
    "$((sudo id) )", it opens a command substitution or nested subshells.
    """
    depth = 0
    i = start + 2
    while i < len(line):
        ch = line[i]
        if ch == "\\":
            i += 2
            continue
        if ch in ("'", '"'):
            # A quoted ")" would end the expression here but not when the
            # line is split; treat the text as commands to stay strict.
            return False
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth == 0:
                return line[i + 1 : i + 2] == ")"
            depth -= 1
        i += 1
    return False


_ANSI_C_ESCAPES = {
    "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n",
    "r": "\r", "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?",
}
# \xHH, \uHHHH and \UHHHHHHHH: the most hex digits each takes.
_ANSI_C_HEX_DIGITS = {"x": 2, "u": 4, "U": 8}


def _ansi_c_string(line: str, start: int) -> Optional[Tuple[str, int]]:
    """Decode the body of a $'...' word starting at line[start], as bash does.

    Returns the decoded text and the index after the closing quote, or None
    when the quote is never closed. Like bash, the text ends at a NUL.
    """
    out: List[str] = []
    i = start
    while i < len(line):
        ch = line[i]
        if ch == "'":
            return "".join(out).split("\x00", 1)[0], i + 1
        if ch != "\\" or i + 1 >= len(line):
            out.append(ch)
            i += 1
            continue
        esc = line[i + 1]
        i += 2
        if esc in _ANSI_C_ESCAPES:
            out.append(_ANSI_C_ESCAPES[esc])
        elif esc in "01234567":
            digits = esc
            while len(digits) < 3 and i < len(line) and line[i] in "01234567":
                digits += line[i]
                i += 1
            out.append(chr(int(digits, 8) & 0xFF))
        elif esc in _ANSI_C_HEX_DIGITS:
            digits = ""
            while (
                len(digits) < _ANSI_C_HEX_DIGITS[esc]
                and i < len(line)
                and line[i] in "0123456789abcdefABCDEF"
            ):
                digits += line[i]
                i += 1
            if not digits:
                out.append("\\" + esc)
            else:
                code = int(digits, 16)
                out.append(chr(code) if code <= 0x10FFFF else "\ufffd")
        elif esc == "c" and i < len(line):
            out.append(chr(ord(line[i]) & 0x1F))
            i += 1
        else:
            out.append("\\" + esc)
    return None


def _split_shell_line(line: str) -> List[str]:
    """Split a shell line into the pieces that run as separate commands.

    Splits on unquoted ``;``, ``&``, ``&&``, ``|``, ``||``, newlines,
    subshell and ``case`` parentheses, ``$(...)`` and backticks, honouring
    quotes (``$'...'`` and ``$"..."`` too) and backslash escapes. A substitution is returned as a command
    of its own and replaced by a placeholder word in the enclosing command,
    so text after it (``x=$(true) sudo id``) stays part of that command.
    Arithmetic (``$((1+2))`` and ``(( i++ ))``) runs no command, so its
    text is dropped; a substitution inside it is still returned.
    """
    commands: List[str] = []
    buf: List[str] = []
    # (kind, quote, enclosing buffer, enclosing command position)
    stack: List[Tuple[str, Optional[str], List[str], bool]] = []
    quote: Optional[str] = None
    in_command_position = True

    def flush(next_is_command: bool) -> None:
        nonlocal in_command_position
        text = "".join(buf).strip()
        if text and in_command_position:
            commands.append(text)
        buf.clear()
        in_command_position = next_is_command

    def open_substitution(kind: str) -> None:
        nonlocal buf, quote, in_command_position
        stack.append((kind, quote, buf, in_command_position))
        buf = []
        quote = None
        in_command_position = True

    def close_substitution() -> None:
        nonlocal buf, quote, in_command_position
        kind = stack[-1][0]
        if kind in _ARITHMETIC:
            # The expression itself is not a command.
            buf.clear()
            arith_depth.pop()
        flush(False)
        _, quote, buf, in_command_position = stack.pop()
        if kind != "((":
            buf.append(_SUBSTITUTION)

    # Parenthesis depth inside each open arithmetic expression.
    arith_depth: List[int] = []

    i = 0
    while i < len(line):
        ch = line[i]
        nxt = line[i + 1] if i + 1 < len(line) else ""
        if quote == "'":
            buf.append(ch)
            if ch == "'":
                quote = None
        elif ch == "\\":
            # A backslash before a newline joins the lines, so the shell
            # reads "su\<newline>do" as "sudo"; other escapes are kept.
            if nxt != "\n":
                buf.append(line[i : i + 2])
            i += 2
            continue
        elif ch == "$" and nxt == "'" and quote is None and (ansi_c := _ansi_c_string(line, i + 2)):
            # $'...' is a quoted word with escapes decoded: $'\x73udo' is
            # sudo. Put it back as a plain quoted word for shlex to read.
            text, i = ansi_c
            buf.append(shlex.quote(text))
            continue
        elif ch == "$" and nxt == '"' and quote is None:
            # $"..." is a double quoted word translated by the locale.
            i += 1
            continue
        elif ch == "$" and nxt == "(" and _is_arithmetic(line, i + 1):
            open_substitution("$((")
            arith_depth.append(0)
            i += 3
            continue
        elif ch == "$" and nxt == "(":
            open_substitution("$(")
            i += 2
            continue
        elif ch == "`":
            if stack and stack[-1][0] == "`":
                close_substitution()
            else:
                open_substitution("`")
        elif quote == '"':
            buf.append(ch)
            if ch == '"':
                quote = None
        elif ch in ("'", '"'):
            buf.append(ch)
            quote = ch
        elif stack and stack[-1][0] in _ARITHMETIC:
            # Inside arithmetic only substitutions run commands: "|", "&"
            # and ";" are operators, and ")" at depth zero ends it.
            if ch == ")" and arith_depth[-1] == 0:
                close_substitution()
                i += 2 if nxt == ")" else 1
                continue
            if ch in "()":
                arith_depth[-1] += 1 if ch == "(" else -1
            buf.append(ch)
        elif (
            ch == "("
            and nxt == "("
            and in_command_position
            and not "".join(buf).strip()
            and _is_arithmetic(line, i)
        ):
            # An arithmetic command such as "(( i++ ))".
            flush(True)
            open_substitution("((")
            arith_depth.append(0)
            i += 2
            continue
        elif ch == ")":
            if stack and stack[-1][0] == "$(":
                close_substitution()
            else:
                # The end of a subshell or of a case pattern: what follows
                # ("case x in a) sudo id;;") is a command again.
                flush(True)
        elif ch == "&" and (nxt == ">" or (buf and buf[-1] in (">", "<"))):
            # Redirections such as 2>&1 and &> are not command separators.
            buf.append(ch)
        elif ch in (";", "&", "|", "\n", "("):
            flush(True)
        else:
            buf.append(ch)
        i += 1
    while stack:
        close_substitution()
    flush(False)
    return commands


def _words(text: str) -> List[str]:
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def _skip_command_prefix(argv: List[str], i: int) -> int:
    """Skip variable assignments, keywords such as ``if``, ``!`` or
    ``time`` with its options, and redirections that may precede the
    command word."""
    while i < len(argv):
        word = argv[i]
        if _ASSIGNMENT_RE.match(word) or word in _SHELL_PREFIX_WORDS:
            i += 1
        elif word == "time":
            # "time -p sudo id" runs sudo: skip the options with the keyword.
            i += 1
            while i < len(argv) and argv[i].startswith("-"):
                i += 2 if argv[i] in _TIME_VALUE_OPTIONS else 1
        elif _REDIRECTION_RE.match(word):
            # ">" alone takes the next word as its target; ">out" does not.
            i += 2 if _REDIRECTION_RE.sub("", word) == "" else 1
        else:
            break
    return i


def _shell_c_script(argv: List[str], i: int) -> Optional[str]:
    """Return the script that ``sh -c`` runs, given the shell's arguments
    from argv[i], or None when no -c option comes before the operands.

    Like bash, the script is the first word after all the options, not the
    word after -c: "bash -c -x 'sudo id'" and "bash -c -- 'sudo id'" run sudo.
    """
    command_mode = False
    while i < len(argv):
        word = argv[i]
        if word in ("--", "-"):
            i += 1
            break
        if word.startswith("--"):
            i += 2 if word in _SHELL_LONG_VALUE_OPTIONS else 1
        elif word.startswith(("-", "+")) and len(word) > 1:
            command_mode = command_mode or (word[0] == "-" and "c" in word[1:])
            # -o NAME and -O NAME (or +o, +O) take the next word.
            i += 2 if "o" in word[1:] or "O" in word[1:] else 1
        else:
            break
    if command_mode and i < len(argv):
        return argv[i]
    return None


def _env_split_string(argv: List[str], i: int) -> Optional[List[str]]:
    """When argv[i] is env's -S STRING (--split-string), return env with
    STRING split into words in its place, then the words after it. None
    otherwise.

    "env -S 'sudo id'" runs sudo, and STRING may hold more options of env
    ("env -S '-i sudo id'"), so the result is read as an env command again.
    """
    word = argv[i]
    if word in ("-S", "--split-string"):
        if i + 1 >= len(argv):
            return None
        return ["env"] + _words(argv[i + 1]) + argv[i + 2 :]
    if word.startswith("--split-string="):
        return ["env"] + _words(word[len("--split-string=") :]) + argv[i + 1 :]
    if word.startswith("-") and not word.startswith("--"):
        # A cluster such as "-iS" or "-S'sudo id'"; an option that takes a
        # value ("-uS" unsets S) ends it.
        for k, ch in enumerate(word[1:], start=1):
            if ch in "uCP":
                return None
            if ch == "S":
                value = word[k + 1 :]
                if value:
                    return ["env"] + _words(value) + argv[i + 1 :]
                if i + 1 >= len(argv):
                    return None
                return ["env"] + _words(argv[i + 1]) + argv[i + 2 :]
    return None


def _resolve_executables(argv: List[str]) -> List[Tuple[str, List[str]]]:
    """Return (executable, argv) for each command argv runs, looking through
    variable assignments, wrappers such as ``env`` or ``nohup``, the
    script given to ``sh -c`` or ``eval``, and function bodies.

    Works through a queue rather than recursing, so a long chain of
    wrappers or nested shells cannot exhaust the interpreter's stack. Each
    nested script is shorter than the line it came from, so this ends.
    """
    found: List[Tuple[str, List[str]]] = []
    pending: deque[List[str]] = deque([argv])
    while pending:
        current = pending.popleft()
        i = _skip_command_prefix(current, 0)
        if i < len(current) and current[i] in _NON_COMMAND_KEYWORDS:
            # Substitutions in these words were split out as commands of
            # their own. A body opened on the same line without a ";", as
            # in "for i do sudo id", is a command again.
            body = [j for j in range(i + 1, len(current)) if current[j] in ("do", "{")]
            if body:
                pending.append(current[body[0] + 1 :])
            continue
        if i < len(current) and current[i] == "function":
            # "function NAME { body": the name is not a command, the body is.
            pending.append(current[i + 2 :])
            continue
        while i < len(current):
            executable = os.path.basename(current[i]).lower()
            found.append((executable, current[i:]))
            i += 1
            if executable == _SUBSTITUTION:
                # The command word comes from a substitution, which may
                # expand to nothing ("$(true) sudo id" runs sudo), so the
                # next word is checked too. An allowed_commands list still
                # refuses the unknown command word itself.
                i = _skip_command_prefix(current, i)
                continue
            if executable in _COMMAND_WRAPPERS:
                value_options = _COMMAND_WRAPPERS[executable]
                split_argv: Optional[List[str]] = None
                # timeout's first operand is its duration in any spelling
                # strtod reads (".5", "1e3", "0x10", "inf"), not the command.
                takes_duration = executable == "timeout"
                while i < len(current):
                    word = current[i]
                    if executable == "env":
                        split_argv = _env_split_string(current, i)
                        if split_argv is not None:
                            break
                    if word in value_options:
                        i += 2
                    elif word.startswith("-") or _ASSIGNMENT_RE.match(word):
                        i += 1
                    elif takes_duration:
                        takes_duration = False
                        i += 1
                    elif _NUMBER_RE.match(word):
                        i += 1
                    else:
                        break
                if split_argv is not None:
                    pending.append(split_argv)
                    break
                if executable == "coproc" and current[i + 1 : i + 2] == ["{"]:
                    i += 1  # "coproc NAME { cmd; }" names the coprocess
                i = _skip_command_prefix(current, i)
                continue
            if executable == "eval":
                # eval joins its arguments with spaces and runs them as a
                # shell line, as sh -c does with its script.
                script = " ".join(current[i:])
                pending.extend(_words(piece) for piece in _split_shell_line(script))
                break
            if executable in _SHELLS:
                script = _shell_c_script(current, i)
                if script is not None:
                    pending.extend(_words(piece) for piece in _split_shell_line(script))
            break
    return found


def _is_root_or_home(word: str) -> bool:
    """True for /, ~, $HOME and their spellings such as "//", "~/" or "/*"."""
    for home in ("${HOME}", "$HOME", "~"):
        if word == home or word.startswith(home + "/"):
            word = "~" + word[len(home) :]
            break
    if not word.startswith(("/", "~")):
        return False
    word = re.sub(r"/+", "/", word).rstrip("*")
    return word.rstrip("/") in ("", "~")


def _is_recursive_rm_of_root_or_home(executable: str, argv: List[str]) -> bool:
    """True when argv is an rm that recursively removes / or the home directory."""
    if executable != "rm":
        return False
    recursive = False
    operands: List[str] = []
    options_done = False
    for word in argv[1:]:
        if options_done or not word.startswith("-") or word == "-":
            operands.append(word)
        elif word == "--":
            options_done = True
        elif word.startswith("--"):
            recursive = recursive or word == "--recursive"
        elif "r" in word[1:].lower():
            recursive = True
    return recursive and any(_is_root_or_home(word) for word in operands)


class SubprocessInterceptor:
    """Audits shell and subprocess invocations to prevent privilege escalation and remote execution."""

    REVERSE_SHELL_PATTERNS = [
        # bash opens /dev/tcp/HOST/PORT for any host name, not only IPv4 literals.
        re.compile(r"/dev/(?:tcp|udp)/[^/\s]+/\d+", re.IGNORECASE),
        re.compile(r"nc(?:\.traditional)?\s+-[el].*\d+", re.IGNORECASE),
        re.compile(r"(?:bash|sh|zsh)\s+-i\s+>&", re.IGNORECASE),
        re.compile(r"mkfifo\s+.*(?:nc|telnet)", re.IGNORECASE),
        re.compile(r"python(?:\d)?\s+-c\s+.*socket\..*pty\.spawn", re.IGNORECASE),
        re.compile(r"perl\s+-e\s+.*use\s+Socket", re.IGNORECASE),
        re.compile(r"socat\s+exec:.*tcp-connect:", re.IGNORECASE),
    ]

    DESTRUCTIVE_PATTERNS = [
        re.compile(r"rm\s+-(?:r[fv]|f[rv]|rf)\s+(?:/|/\*|~|~/\*|\$HOME|\$HOME/\*)(\s+|$)", re.IGNORECASE),
        re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", re.IGNORECASE),  # fork bomb
        re.compile(r"dd\s+if=.*\s+of=/dev/[sh]d[a-z]", re.IGNORECASE),
        re.compile(r"mkfs(?:\.[a-z0-9]+)?\s+/dev/[sh]d[a-z]", re.IGNORECASE),
        re.compile(r">/dev/[sh]d[a-z]", re.IGNORECASE),
    ]

    @classmethod
    def tokenize(cls, command: Union[str, Sequence[str]]) -> List[str]:
        """Convert command input safely to tokenized argv list."""
        if isinstance(command, (list, tuple)):
            return [str(arg) for arg in command]

        if not isinstance(command, str) or not command.strip():
            return []

        # Safe shlex splitting
        try:
            return shlex.split(command)
        except ValueError as e:
            # Syntax error in command string (e.g. unclosed quote)
            raise ValueError(f"Malformed shell string: {str(e)}") from e

    @classmethod
    def audit_command(
        cls,
        command: Union[str, Sequence[str]],
        policy: SandboxPolicy,
    ) -> Tuple[bool, List[str], List[SecurityViolation]]:
        """Audit command tokens and detect disallowed binaries or shell payloads."""
        violations: List[SecurityViolation] = []

        if not policy.allow_subprocesses:
            violations.append(
                SecurityViolation(
                    category="SUBPROCESS_BLOCKED",
                    severity=ViolationSeverity.CRITICAL,
                    message="Subprocess execution is globally disabled by policy",
                    target=str(command),
                )
            )
            return False, [], violations

        cmd_str = command if isinstance(command, str) else " ".join(command)

        # 1. Reverse shell detection
        for pattern in cls.REVERSE_SHELL_PATTERNS:
            if pattern.search(cmd_str):
                violations.append(
                    SecurityViolation(
                        category="REVERSE_SHELL_DETECTED",
                        severity=ViolationSeverity.CRITICAL,
                        message=f"Interactive reverse shell pattern identified: {pattern.pattern}",
                        target=cmd_str,
                        metadata={"pattern": pattern.pattern},
                    )
                )

        # 2. Destructive command detection
        for pattern in cls.DESTRUCTIVE_PATTERNS:
            if pattern.search(cmd_str):
                violations.append(
                    SecurityViolation(
                        category="CATASTROPHIC_DESTRUCTION",
                        severity=ViolationSeverity.CRITICAL,
                        message="Catastrophic filesystem or system wipe command detected",
                        target=cmd_str,
                        metadata={"pattern": pattern.pattern},
                    )
                )

        # 3. Tokenize command
        try:
            tokens = cls.tokenize(command)
        except ValueError as err:
            violations.append(
                SecurityViolation(
                    category="MALFORMED_COMMAND",
                    severity=ViolationSeverity.HIGH,
                    message=str(err),
                    target=cmd_str,
                )
            )
            return False, [], violations

        if not tokens:
            return True, [], []

        # Every command the line runs is checked, not only the first word:
        # "ls; sudo id", "env sudo id" and "sh -c 'sudo id'" all run sudo.
        if isinstance(command, str):
            pieces = [_words(piece) for piece in _split_shell_line(command)]
        else:
            pieces = [tokens]
        commands: List[Tuple[str, List[str]]] = []
        for piece in pieces:
            commands.extend(_resolve_executables(piece))

        for executable, argv in commands:
            violations.extend(cls._audit_single_command(executable, argv, cmd_str, policy))

        # The patterns above miss rm spellings such as "rm -r -f /",
        # "rm -rfv /", "rm -rf ~/" or a quoted "/", so check the parsed words too.
        if any(_is_recursive_rm_of_root_or_home(exe, argv) for exe, argv in commands) and not any(
            v.category == "CATASTROPHIC_DESTRUCTION" for v in violations
        ):
            violations.append(
                SecurityViolation(
                    category="CATASTROPHIC_DESTRUCTION",
                    severity=ViolationSeverity.CRITICAL,
                    message="Catastrophic filesystem or system wipe command detected",
                    target=cmd_str,
                    metadata={"rule": "recursive rm of root or home directory"},
                )
            )

        is_allowed = len(violations) == 0
        return is_allowed, tokens, violations

    @classmethod
    def _audit_single_command(
        cls,
        executable: str,
        tokens: List[str],
        cmd_str: str,
        policy: SandboxPolicy,
    ) -> List[SecurityViolation]:
        """Check one command of a shell line against the binary rules."""
        violations: List[SecurityViolation] = []

        # 4. Check forbidden commands
        if executable in policy.forbidden_commands:
            violations.append(
                SecurityViolation(
                    category="FORBIDDEN_BINARY_EXECUTION",
                    severity=ViolationSeverity.CRITICAL,
                    message=f"Executable '{executable}' is forbidden by sandbox policy",
                    target=executable,
                    metadata={"forbidden_binary": executable},
                )
            )

        # 5. Check allowed commands whitelist if specified
        if policy.allowed_commands is not None:
            if executable not in policy.allowed_commands:
                violations.append(
                    SecurityViolation(
                        category="UNAUTHORIZED_BINARY_EXECUTION",
                        severity=ViolationSeverity.CRITICAL,
                        message=f"Executable '{executable}' is not in allowed command whitelist",
                        target=executable,
                        metadata={"allowed_commands": policy.allowed_commands},
                    )
                )

        # 6. Sudo or privilege escalation flags
        if executable in ("sudo", "su", "doas") or "-u" in tokens and "root" in tokens:
            violations.append(
                SecurityViolation(
                    category="PRIVILEGE_ESCALATION",
                    severity=ViolationSeverity.CRITICAL,
                    message="Privilege escalation via superuser invocation is blocked",
                    target=cmd_str,
                )
            )

        # 7. Dangerous file modification flags on system root
        if executable in ("chmod", "chown") and any(
            t in ("-R", "-r", "--recursive") for t in tokens
        ) and any(t in ("/", "/*", "/etc", "/usr", "/System") for t in tokens):
            violations.append(
                SecurityViolation(
                    category="RECURSIVE_ROOT_PERMISSIONS_TAMPERING",
                    severity=ViolationSeverity.CRITICAL,
                    message="Recursive permission changes on root or system folders are forbidden",
                    target=cmd_str,
                )
            )

        return violations

    @classmethod
    def sanitize_environment(
        cls,
        env: Optional[Dict[str, str]],
        policy: SandboxPolicy,
    ) -> Dict[str, str]:
        """Strip sensitive credentials and API keys from child process environment."""
        source_env = os.environ.copy() if env is None else env.copy()

        if not policy.sanitize_environment:
            return source_env

        # Names are case sensitive on POSIX, so github_token reaches a child
        # as surely as GITHUB_TOKEN does: match the patterns in any case.
        compiled_patterns = [
            re.compile(p, re.IGNORECASE) for p in policy.forbidden_env_patterns
        ]
        sanitized: Dict[str, str] = {}

        for key, val in source_env.items():
            # Check if key matches any forbidden credential pattern
            is_forbidden = any(pat.search(key) for pat in compiled_patterns)
            if not is_forbidden:
                sanitized[key] = val

        return sanitized
