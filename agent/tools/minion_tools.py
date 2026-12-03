from __future__ import annotations

import re
import shlex
import subprocess

_MINION_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_MAX_MINION_LEN = 253

# The salt CLI turns any single-line argument that looks like `name=value` into a
# keyword argument (salt.utils.args.KWARG_REGEX). A script opening with a shell
# variable assignment would therefore be swallowed whole as a kwarg, leaving
# cmd.run without its positional `cmd`, so prefix such commands with a no-op.
_SALT_KWARG_LEADER = re.compile(r"^[^\d\W][\w.-]*=")

SALT_CLI_TIMEOUT = 45
SUBPROCESS_TIMEOUT = 90

# Paging limits for `read_file_minion` and `read_repo_file`. A page stops at
# whichever comes first, the line limit or READ_PAGE_CHARS, so one long-lined file
# cannot flood the model's context.
DEFAULT_READ_LINES = 300
MAX_READ_LINES = 2000
MAX_READ_LINE_CHARS = 1000
READ_PAGE_CHARS = 30_000
MAX_READ_CHARS = 200_000

# Limits for `ls_minion`.
MAX_LS_ENTRIES = 300
MAX_LS_LINE_CHARS = 500

# Limits for `get_processes`, whose output opens every scan prompt.
MAX_PROCESS_LINE_CHARS = 400
MAX_PROCESS_LIST_CHARS = 100_000

# Result limits for `grep_file_minion`.
DEFAULT_GREP_MATCHES = 100
MAX_GREP_MATCHES = 500

# Limits on model-supplied paths and patterns. Short enough that the operator can
# read a whole approval prompt, which shows these values in full.
MAX_PATH_LEN = 1024
MAX_PATTERN_LEN = 512


def validate_minion(minion: str) -> str:
    if (
        not isinstance(minion, str)
        or len(minion) > _MAX_MINION_LEN
        or not _MINION_ID_RE.fullmatch(minion)
    ):
        raise ValueError(f"Invalid minion id: {minion!r}")
    return minion


def salt_run(minion: str, command: str, salt_timeout: int = SALT_CLI_TIMEOUT) -> str:
    validate_minion(minion)
    if _SALT_KWARG_LEADER.match(command):
        command = f":; {command}"
    result = subprocess.run(
        ["salt", "-t", str(salt_timeout), minion, "cmd.run", command, "--out=txt"],
        capture_output=True,
        text=True,
        timeout=SUBPROCESS_TIMEOUT + max(0, salt_timeout - SALT_CLI_TIMEOUT),
    )
    # Salt passes the remote exit code through, so a non-zero return says nothing
    # about whether the command produced usable output -- `find`, `grep` and
    # friends routinely exit non-zero with a perfectly good result on stdout.
    # Salt's own failures (no response, auth errors) also land on stdout and are
    # more informative than the generic stderr line.
    output = result.stdout.strip()
    if output:
        return output
    if result.returncode != 0 and result.stderr:
        return f"ERROR: {result.stderr.strip()}"
    return output


def validate_path(path: object) -> str:
    """Check a model-supplied minion path and return it unchanged.

    Only plain absolute paths pass: a leading `/` keeps the value from ever being
    parsed as a command-line option (`file -f<path>` dumps file contents), and
    rejecting `..` and non-printable characters means the path the operator sees
    in an approval prompt is the path that is opened.
    """
    if not isinstance(path, str) or not path:
        raise ValueError("path must be a non-empty string")
    if len(path) > MAX_PATH_LEN:
        raise ValueError(f"path is longer than {MAX_PATH_LEN} characters")
    if not path.startswith("/"):
        raise ValueError(f"path must be absolute (start with '/'): {path!r}")
    if not path.isprintable():
        raise ValueError(f"path contains non-printable characters: {path!r}")
    if ".." in path.split("/"):
        raise ValueError(f"path must not contain '..' components: {path!r}")
    return path


def _strip_salt_prefix(minion: str, line: str) -> str:
    """Drop the `<minion>: ` prefix that `--out=txt` puts on every output line."""
    prefix = f"{minion}: "
    return line[len(prefix):] if line.startswith(prefix) else line


def ls_minion(minion: str, path: str) -> str:
    """Run 'ls -la <path>' on the given Salt minion.

    Capped on the minion at MAX_LS_ENTRIES entries of MAX_LS_LINE_CHARS each: upload
    and cache directories hold tens of thousands of files.
    """
    validate_path(path)
    cap = (
        f"awk 'NR<={MAX_LS_ENTRIES + 1}{{print substr($0,1,{MAX_LS_LINE_CHARS});next}} "
        f'END{{if(NR>{MAX_LS_ENTRIES + 1})print "... [" NR-{MAX_LS_ENTRIES + 1} '
        f'" more entries not shown; listing stopped at {MAX_LS_ENTRIES}]"}}\''
    )
    return salt_run(minion, f"ls -la -- {shlex.quote(path)} 2>&1 | {cap}")


def file_minion(minion: str, path: str) -> str:
    """Run 'file <path>' on the given Salt minion to identify the file type."""
    validate_path(path)
    return salt_run(minion, f"file -- {shlex.quote(path)}")


def resolve_path_minion(minion: str, path: str) -> str:
    """Return the canonical path of an existing regular file on the minion.

    Symlinks are followed here, before the operator is asked, so that the approval
    prompt can name the file that will really be opened. The result goes through
    `validate_path` as well: a target whose name cannot be displayed faithfully is
    refused rather than shown in a misleading form.
    """
    validate_path(path)
    script = (
        f"p={shlex.quote(path)}; "
        'r=$(realpath -e -- "$p" 2>/dev/null) || { echo "ERROR: no such path: $p"; exit 0; }; '
        '[ -f "$r" ] || { echo "ERROR: not a regular file: $r"; exit 0; }; '
        'printf "RESOLVED:%s\n" "$r"'
    )
    output = salt_run(minion, script)
    lines = [_strip_salt_prefix(minion, line) for line in output.splitlines()]
    if len(lines) != 1 or not lines[0].startswith("RESOLVED:"):
        detail = lines[0] if len(lines) == 1 else "unexpected output from the minion"
        raise ValueError(f"could not resolve {path!r}: {detail}")
    return validate_path(lines[0][len("RESOLVED:"):])


# Shell guard shared by the operator-approved file tools. `$p` must already be the
# canonical path the operator approved; if it is (or has since become) a symlink,
# or any directory above it has, the call is refused instead of following it.
_CANONICAL_FILE_GUARD = (
    '[ -e "$p" ] || { echo "ERROR: no such path: $p"; exit 0; }; '
    '[ "$(realpath -e -- "$p" 2>/dev/null)" = "$p" ] || '
    '{ echo "ERROR: not a canonical path (symlink, or changed since approval): $p"; exit 0; }; '
    '[ -f "$p" ] || { echo "ERROR: not a regular file: $p"; exit 0; }; '
)


def _truncate(output: str, limit: int, what: str) -> str:
    if len(output) <= limit:
        return output
    return f"{output[:limit]}\n... [{what} truncated at {limit} characters]"


def read_page_range(offset: object, limit: object) -> tuple[int, int]:
    """Turn model-supplied `offset`/`limit` into the 1-based (first, last) lines to read."""
    if offset is None:
        start = 1
    else:
        try:
            start = max(1, int(offset))
        except (TypeError, ValueError):
            raise ValueError(f"offset must be an integer line number, got {offset!r}")
    if limit is None:
        count = DEFAULT_READ_LINES
    else:
        try:
            count = int(limit)
        except (TypeError, ValueError):
            raise ValueError(f"limit must be an integer, got {limit!r}")
        count = max(1, min(count, MAX_READ_LINES))
    return start, start + count - 1


_PAGE_LINE_RE = re.compile(r"^(?:[A-Za-z0-9._-]+: )?\s*(\d+)\| ", re.MULTILINE)


def clip_page(page: str, budget: int = READ_PAGE_CHARS) -> str:
    """Cut a numbered page at the last whole line within `budget` characters.

    The note appended to a clipped page names the offset to continue at, so the
    model can keep paging instead of re-reading the same oversized page.
    """
    if len(page) <= budget:
        return page
    cut = page.rfind("\n", 0, budget)
    kept = page[:cut] if cut > 0 else page[:budget]
    numbers = _PAGE_LINE_RE.findall(kept)
    if not numbers:
        return f"{kept}\n... [page truncated at {budget} characters]"
    last = int(numbers[-1])
    return (
        f"{kept}\n... [page truncated at {budget} characters after line {last}; "
        f"continue with offset={last + 1}, or use a grep tool to find the relevant lines]"
    )


def read_file_minion(
    minion: str,
    path: str,
    offset: int = 1,
    limit: int | None = None,
) -> str:
    """Read a page of a text file on the minion, prefixed with absolute line numbers.

    This is the one tool that can pull arbitrary file contents off a minion: in the
    chat every call is operator-approved, and unattended scans get it only with
    `salt.scan_file_reads`.
    Reads at most MAX_READ_LINES lines and READ_PAGE_CHARS characters starting at
    `offset` (1-based); binary files are refused rather than dumped. `path` must be
    canonical (see `resolve_path_minion`): symlinks are refused, not followed.
    """
    validate_path(path)
    start, end = read_page_range(offset, limit)

    script = (
        f"p={shlex.quote(path)}; "
        + _CANONICAL_FILE_GUARD
        + '[ -r "$p" ] || { echo "ERROR: not readable by the salt minion user: $p"; exit 0; }; '
        'n=$(head -c 8192 "$p" | wc -c); m=$(head -c 8192 "$p" | tr -d "\\000" | wc -c); '
        '[ "$n" = "$m" ] || '
        '{ echo "ERROR: file looks binary (NUL bytes); use file_minion instead: $p"; exit 0; }; '
        'total=$(awk "END{print NR}" "$p"); '
        f'echo "--- $p (lines {start}-{end} of $total) ---"; '
        f"awk -v s={start} -v e={end} "
        "'NR>=s&&NR<=e{printf \"%6d| %s\\n\", NR, substr($0,1,"
        f"{MAX_READ_LINE_CHARS})}} NR>e{{exit}}' \"$p\""
    )
    output = salt_run(minion, script)
    if not output:
        return f"(no output; {path} may be empty or unreadable)"
    return clip_page(output)


def grep_file_minion(
    minion: str,
    pattern: str,
    path: str,
    max_matches: int | None = None,
) -> str:
    """Grep one regular file on the minion for an extended regular expression.

    Gated like `read_file_minion`. Deliberately not recursive: one approval covers
    exactly one file. `path` must be canonical
    (see `resolve_path_minion`). Binary files are skipped, long lines are cut, and
    the match count is capped so a broad pattern cannot flood the context.
    """
    if not isinstance(pattern, str) or not pattern:
        raise ValueError("pattern must be a non-empty string")
    if len(pattern) > MAX_PATTERN_LEN:
        raise ValueError(f"pattern is longer than {MAX_PATTERN_LEN} characters")
    if not pattern.isprintable():
        raise ValueError("pattern contains non-printable characters")
    validate_path(path)
    if max_matches is None:
        cap = DEFAULT_GREP_MATCHES
    else:
        try:
            cap = int(max_matches)
        except (TypeError, ValueError):
            raise ValueError(f"max_matches must be an integer, got {max_matches!r}")
        cap = max(1, min(cap, MAX_GREP_MATCHES))

    script = (
        f"p={shlex.quote(path)}; "
        + _CANONICAL_FILE_GUARD
        + f"grep -nIE -e {shlex.quote(pattern)} -- \"$p\" 2>/dev/null "
        f"| cut -c1-500 | head -n {cap}"
    )
    output = salt_run(minion, script)
    if not output:
        return f"No matches for pattern {pattern!r} in {path}"
    # `--out=txt` prefixes every line with `<minion>: `, so the in-band guards
    # from the script arrive prefixed while salt_run's own errors do not.
    first_line = output.split("\n", 1)[0]
    if first_line.startswith(("ERROR:", f"{minion}: ERROR:")):
        return output
    matches = output.count("\n") + 1
    if matches >= cap:
        output += f"\n... [stopped at {cap} matches; narrow the pattern]"
    return _truncate(output, MAX_READ_CHARS, "grep output")


def get_os_info(minion: str) -> str:
    """Return parsed /etc/os-release contents (OS name, version, ID)."""
    return salt_run(minion, "cat /etc/os-release")


def get_salt_grains(minion: str) -> str:
    """Return Salt grains (system metadata) for the minion."""
    validate_minion(minion)
    result = subprocess.run(
        ["salt", "-t", str(SALT_CLI_TIMEOUT), minion, "grains.items", "--out=yaml"],
        capture_output=True,
        text=True,
        timeout=SUBPROCESS_TIMEOUT,
    )
    if result.returncode != 0 and result.stderr:
        return f"ERROR: {result.stderr.strip()}"
    return result.stdout.strip()


def get_processes(minion: str) -> str:
    """Return host process list from the minion, excluding processes inside containers.

    Filters out any PID whose /proc/<pid>/cgroup matches a known container runtime
    (Docker, Podman, CRI-O, containerd/Kubernetes, LXC) so that processes from
    `docker compose` and similar do not appear as host-level installed applications.

    Kernel threads are only counted: a many-core host runs hundreds of them and they
    say nothing about installed software. They are recognised by VSZ 0 as well as the
    bracketed name, so a user-space process disguised as `[kworker]` is still listed.
    Lines are cut at MAX_PROCESS_LINE_CHARS (VM command lines run to several KB).
    """
    awk = (
        "NR==1{print;next}"
        "$5==0&&$11~/^\\[.*\\]$/{kthreads++;next}"
        "{pid=$2;cg=\"/proc/\" pid \"/cgroup\";skip=0;"
        "while((getline l<cg)>0)"
        "if(l~/(docker|libpod|crio|cri-containerd)-[0-9a-f]{6,}|\\/docker\\/[0-9a-f]|kubepods|\\/lxc\\/|lxc\\.payload/)"
        "{skip=1;break}"
        "close(cg);if(skip)next;"
        f"if(length($0)>{MAX_PROCESS_LINE_CHARS})"
        f"print substr($0,1,{MAX_PROCESS_LINE_CHARS}) \" ... [cut]\";else print}}"
        "END{if(kthreads)print \"... [\" kthreads \" kernel threads omitted]\"}"
    )
    output = salt_run(minion, f"ps aux | awk '{awk}'")
    if output.startswith("ERROR:"):
        return output
    lines = [_strip_salt_prefix(minion, line) for line in output.splitlines()]
    return _truncate("\n".join(lines), MAX_PROCESS_LIST_CHARS, "process list")


def get_running_services(minion: str) -> str:
    """List currently running systemd services."""
    return salt_run(
        minion,
        "systemctl list-units --type=service --state=running --no-pager --plain",
    )


def get_failed_services(minion: str) -> str:
    """List failed systemd units."""
    return salt_run(
        minion,
        "systemctl list-units --type=service --state=failed --no-pager --plain",
    )


# Appends a SCOPE column to `ss -p` output, derived from the owning PID's cgroup:
# host, container:<id>, host-portmap->container, or unknown (no PID visible).
_SS_SCOPE_AWK = (
    'NR==1{print $0"  SCOPE";next}'
    'function classify(l){'
    'if(match(l,/(docker|libpod|crio|cri-containerd)-[0-9a-f]{6,}/))'
    '{id=substr(l,RSTART,RLENGTH);sub(/^[a-z-]+-/,"",id);'
    'return "container:" substr(id,1,12)}'
    'if(l~/kubepods|\\/lxc\\/|lxc\\.payload|\\/docker\\/[0-9a-f]/)return "container";'
    'return ""}'
    '{scope="";comm="";'
    'if(match($0,/"[^"]+"/))comm=substr($0,RSTART+1,RLENGTH-2);'
    'if(match($0,/cgroup:[^ ]+/))scope=classify(substr($0,RSTART,RLENGTH));'
    'if(scope==""&&match($0,/pid=[0-9]+/)){'
    'pid=substr($0,RSTART+4,RLENGTH-4);cg="/proc/" pid "/cgroup";'
    'while((getline l<cg)>0){scope=classify(l);if(scope!="")break}'
    'close(cg)}'
    'if(scope=="")scope=($0~/cgroup:|pid=/)?"host":"unknown";'
    'if(scope=="host"&&(comm=="docker-proxy"||comm=="rootlesskit"||comm=="slirp4netns"))'
    'scope="host-portmap->container";'
    'print $0"  "scope}'
)

# Row cap for `get_network_connections`; busy servers hold thousands of sockets.
MAX_CONNECTION_ROWS = 1000


def get_listening_ports(minion: str) -> str:
    """Return TCP and UDP listening sockets with associated processes (ss -tulpen).

    Each row gets a SCOPE column derived from the owning PID's cgroup, because a
    container that binds 0.0.0.0 inside its own namespace is not the same risk as
    a host daemon on all host interfaces, and raw `ss` output cannot tell them
    apart.
    """
    legend = (
        "echo '--- legend: SCOPE column ---'; "
        "echo 'host                  = process runs directly on the host; "
        "a 0.0.0.0 bind really is exposed on every host interface'; "
        "echo 'container:<id>        = process runs inside that container; "
        "a 0.0.0.0 bind is inside the container network namespace, not the host'; "
        "echo 'host-portmap->container = port-forwarding helper (docker-proxy/rootlesskit); "
        "the listen address shown is the host-side publish address chosen by the "
        "container runtime -- check get_containers for the mapping'; "
        "echo 'unknown               = no owning PID visible (ss lacked permission)'; "
        "echo; "
    )
    return salt_run(minion, f"{legend}ss -tulpen | awk '{_SS_SCOPE_AWK}'")


def get_network_connections(minion: str) -> str:
    """Return established TCP connections and connected UDP sockets (ss -tunpe).

    The counterpart of `get_listening_ports` for traffic already flowing, which is
    where command-and-control channels and exfiltration show up. Rows carry the
    same SCOPE column and are capped at MAX_CONNECTION_ROWS.
    """
    legend = (
        "echo '--- legend ---'; "
        "echo 'Local Address:Port = this host; Peer Address:Port = the remote end'; "
        "echo 'SCOPE host = owned by a host process; container:<id> = owned by a process "
        "in that container; unknown = no owning PID visible'; "
        "echo; "
    )
    cap = (
        f"awk 'NR<={MAX_CONNECTION_ROWS + 1}{{print}} "
        f'NR=={MAX_CONNECTION_ROWS + 2}{{print "... [stopped at {MAX_CONNECTION_ROWS} connections]"}}\''
    )
    output = salt_run(
        minion,
        f"{legend}ss -tunpe state established | awk '{_SS_SCOPE_AWK}' | {cap}",
    )
    return _truncate(output, MAX_READ_CHARS, "connection list")


# Linux never hands out PIDs above 2^22 (PID_MAX_LIMIT).
_MAX_PID = 4_194_304


def validate_pid(pid: object) -> int:
    if isinstance(pid, bool):
        raise ValueError(f"pid must be a positive integer, got {pid!r}")
    try:
        value = int(pid)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        raise ValueError(f"pid must be a positive integer, got {pid!r}") from None
    if isinstance(pid, float) and pid != value:
        raise ValueError(f"pid must be a positive integer, got {pid!r}")
    if not 0 < value <= _MAX_PID:
        raise ValueError(f"pid out of range: {pid!r}")
    return value


def get_process_details(minion: str, pid: object) -> str:
    """Return what /proc knows about one process, for triaging a suspicious PID.

    Binary path (a `(deleted)` suffix means the file was removed after start, a
    common trait of dropped malware), SHA-256 of the running image, command line,
    working and root directory, cgroup, parent chain, open file descriptors and
    sockets. The environment is deliberately not read: it routinely holds secrets.
    """
    number = validate_pid(pid)
    script = (
        f"d=/proc/{number}; "
        f'[ -d "$d" ] || {{ echo "ERROR: no such process: {number}"; exit 0; }}; '
        "echo '--- process ---'; "
        f"ps -o pid,ppid,user,lstart,etime,stat,comm -p {number}; "
        "echo '--- status ---'; "
        "grep -E '^(Name|State|Uid|Gid|PPid|NSpid|Threads|Seccomp|CapEff):' \"$d/status\"; "
        "echo '--- exe ---'; readlink \"$d/exe\" 2>&1; "
        "echo '--- exe sha256 ---'; timeout 20 sha256sum \"$d/exe\" 2>&1 | cut -d' ' -f1; "
        "echo '--- cmdline ---'; tr '\\000' ' ' < \"$d/cmdline\" | cut -c1-4000; echo; "
        "echo '--- cwd ---'; readlink \"$d/cwd\" 2>&1; "
        "echo '--- root ---'; readlink \"$d/root\" 2>&1; "
        "echo '--- cgroup ---'; head -n 20 \"$d/cgroup\"; "
        "echo '--- parent chain ---'; "
        f"c={number}; i=0; "
        'while [ "$c" -gt 1 ] && [ "$i" -lt 30 ]; do '
        "c=$(awk '/^PPid:/{print $2}' /proc/$c/status 2>/dev/null); "
        '[ -n "$c" ] || break; '
        'ps -o pid=,user=,args= -p "$c" | cut -c1-300; i=$((i+1)); done; '
        "echo '--- open file descriptors ---'; "
        'n=0; for f in "$d"/fd/*; do [ -e "$f" ] || [ -L "$f" ] || continue; '
        'n=$((n+1)); [ "$n" -le 300 ] || { echo "... [more descriptors omitted]"; break; }; '
        'printf "%s -> %s\\n" "${f##*/}" "$(readlink "$f")"; done; '
        "echo '--- sockets ---'; "
        f"ss -tunap 2>/dev/null | grep -E 'pid={number},' | head -n 200"
    )
    return _truncate(salt_run(minion, script), MAX_READ_CHARS, "process details")


# Verifying every installed package hashes every packaged file and takes minutes
# on a typical server, so that mode gets its own, longer salt timeout. The command
# on the minion stops first, so partial results still come back.
_VERIFY_TIMEOUT = 35
_VERIFY_ALL_TIMEOUT = 240
_VERIFY_ALL_SALT_TIMEOUT = _VERIFY_ALL_TIMEOUT + 15
_VERIFY_MAX_LINES = 500


def verify_packages(minion: str, path: object = None) -> str:
    """Check installed files against the package manager's checksums.

    Without `path`, verifies every installed package (`dpkg --verify` or `rpm -Va`)
    and reports only deviations. With `path`, names the package owning that file
    and verifies just that package; an unowned file under a system directory is a
    finding in itself.
    """
    if path is None or path == "":
        script = (
            "if command -v dpkg >/dev/null 2>&1; then "
            "echo '--- dpkg --verify (only deviations are listed) ---'; "
            "echo 'legend: ??5?????? = checksum differs from the package; "
            "c = config file, where changes are expected; missing = file deleted'; "
            f"out=$(timeout {_VERIFY_ALL_TIMEOUT} dpkg --verify 2>&1); rc=$?; "
            "elif command -v rpm >/dev/null 2>&1; then "
            "echo '--- rpm -Va (only deviations are listed) ---'; "
            "echo 'legend: S size, M mode, 5 digest, U user, G group, T mtime differ; "
            "c = config file, where changes are expected; missing = file deleted'; "
            f"out=$(timeout {_VERIFY_ALL_TIMEOUT} rpm -Va 2>&1); rc=$?; "
            "else echo 'ERROR: neither dpkg nor rpm found'; exit 0; fi; "
            'if [ -z "$out" ]; then echo "(no deviations)"; '
            f'else printf "%s\\n" "$out" | head -n {_VERIFY_MAX_LINES}; fi; '
            f'[ "$rc" = 124 ] && echo "... [verification timed out after {_VERIFY_ALL_TIMEOUT} s; '
            'results are incomplete]"; '
            f'[ "$(printf "%s\\n" "$out" | wc -l)" -gt {_VERIFY_MAX_LINES} ] && '
            f'echo "... [stopped at {_VERIFY_MAX_LINES} lines]"; exit 0'
        )
        return salt_run(minion, script, salt_timeout=_VERIFY_ALL_SALT_TIMEOUT)

    validate_path(path)
    # On merged-/usr systems /bin, /sbin and /lib are symlinks into /usr, but dpkg
    # records whichever spelling the package shipped. Try the path as given, its
    # resolved form, and the /usr-toggled variant of both before calling a file
    # unowned: a false "NOT OWNED" would look like a planted binary.
    script = (
        f"p={shlex.quote(path)}; "
        '[ -e "$p" ] || [ -L "$p" ] || echo "NOTE: $p does not exist on the minion"; '
        "if command -v dpkg >/dev/null 2>&1; then "
        'r=$(realpath -m -- "$p" 2>/dev/null); o=; '
        'for c in "$p" "$r"; do [ -n "$c" ] || continue; '
        'case "$c" in /usr/*) a="${c#/usr}";; *) a="/usr$c";; esac; '
        'for q in "$c" "$a"; do o=$(dpkg -S "$q" 2>/dev/null) && [ -n "$o" ] && break 2; o=; done; '
        "done; "
        'if [ -z "$o" ]; then echo "NOT OWNED: no installed package contains $p'
        ' (also tried its resolved and /usr-merged forms)"; exit 0; fi; '
        'echo "--- owner (dpkg -S) ---"; printf "%s\\n" "$o"; '
        "pkgs=$(printf '%s\\n' \"$o\" | grep -v '^diversion ' | sed -n 's/: \\/.*//p' "
        "| tr ',' ' ' | head -n 5); "
        'for k in $pkgs; do echo "--- dpkg --verify $k (only deviations are listed) ---"; '
        f'r=$(timeout {_VERIFY_TIMEOUT} dpkg --verify "$k" 2>&1); '
        '[ -n "$r" ] && printf "%s\\n" "$r" | head -n 200 || echo "(no deviations)"; done; '
        "elif command -v rpm >/dev/null 2>&1; then "
        'o=$(rpm -qf -- "$p" 2>&1); '
        'case "$o" in *"not owned"*|*"No such file"*) echo "NOT OWNED: $o"; exit 0;; esac; '
        'echo "--- owner (rpm -qf) ---"; printf "%s\\n" "$o"; '
        'for k in $(printf "%s\\n" "$o" | head -n 5); do echo "--- rpm -V $k ---"; '
        f'r=$(timeout {_VERIFY_TIMEOUT} rpm -V "$k" 2>&1); '
        '[ -n "$r" ] && printf "%s\\n" "$r" | head -n 200 || echo "(no deviations)"; done; '
        "else echo 'ERROR: neither dpkg nor rpm found'; fi"
    )
    return salt_run(minion, script)


def stat_file_minion(minion: str, path: str) -> str:
    """Return `stat` metadata and the SHA-256 of one regular file on the minion.

    Gated like `read_file_minion`: hashing reads the whole file. `path` must be
    canonical (see `resolve_path_minion`).
    """
    validate_path(path)
    script = (
        f"p={shlex.quote(path)}; "
        + _CANONICAL_FILE_GUARD
        + "echo '--- stat ---'; stat -- \"$p\"; "
        "echo '--- sha256 ---'; "
        'h=$(timeout 30 sha256sum -- "$p" 2>&1); rc=$?; '
        'if [ "$rc" = 124 ]; then echo "(hashing timed out after 30 s)"; '
        'elif [ "$rc" != 0 ]; then printf "%s\\n" "$h"; '
        'else printf "%s\\n" "${h%% *}"; fi'
    )
    return salt_run(minion, script)


def get_suid_files(minion: str) -> str:
    """Return SUID binaries under common system paths (/usr /bin /sbin /opt)."""
    return salt_run(
        minion,
        "find /usr /bin /sbin /opt -perm -4000 -type f 2>/dev/null",
    )


def get_users(minion: str) -> str:
    """Return user accounts from /etc/passwd (username:uid:gid:home:shell)."""
    return salt_run(
        minion,
        "awk -F: '{print $1\":\"$3\":\"$4\":\"$6\":\"$7}' /etc/passwd",
    )


def get_cron_jobs(minion: str, include_root_crontab: bool = False) -> str:
    """Return a listing of the cron.* directories, plus root's crontab if allowed.

    The crontab is file content, so it is only included when the operator has
    consented to that read (config pre-approval, or a per-call approval in chat).
    """
    crontab = (
        "crontab -l 2>/dev/null; "
        if include_root_crontab
        else "echo '(not shown: reading root crontab has not been approved by the operator)'; "
    )
    return salt_run(
        minion,
        f"echo '--- root crontab ---'; {crontab}"
        "for d in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do "
        "echo \"--- $d ---\"; ls -la \"$d\" 2>/dev/null; done",
    )


def get_last_logins(minion: str) -> str:
    """Return the last 20 login records (last -n 20)."""
    return salt_run(minion, "last -n 20")


def get_support_status(minion: str) -> str:
    """Run `check-support-status` on the minion (Debian only).

    Lists installed packages whose security support has ended or is limited.
    """
    return salt_run(minion, "check-support-status")


def get_containers(minion: str) -> str:
    """List running Docker, Podman, and LXC containers on the minion.

    Missing runtimes are reported as such rather than failing the call. Output is
    grouped under `--- docker ---`, `--- podman ---`, and `--- lxc ---` sections.
    """
    return salt_run(
        minion,
        "echo '--- docker ---'; "
        "if command -v docker >/dev/null 2>&1; then "
        "docker ps --format 'table {{.ID}}\\t{{.Image}}\\t{{.Status}}\\t{{.Names}}\\t{{.Ports}}' 2>&1; "
        "else echo '(docker not installed)'; fi; "
        "echo; echo '--- podman ---'; "
        "if command -v podman >/dev/null 2>&1; then "
        "podman ps --format 'table {{.ID}}\\t{{.Image}}\\t{{.Status}}\\t{{.Names}}\\t{{.Ports}}' 2>&1; "
        "else echo '(podman not installed)'; fi; "
        "echo; echo '--- lxc ---'; "
        "if command -v lxc-ls >/dev/null 2>&1; then lxc-ls --running -f 2>&1; "
        "else echo '(lxc-ls not installed)'; fi",
    )
