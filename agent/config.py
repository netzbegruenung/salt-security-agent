from __future__ import annotations

import ipaddress
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

CONFIG_PATH_ENV_VAR = "SALT_SECURITY_AGENT_CONFIG"
DEFAULT_CONFIG_PATH = "/etc/salt-security-agent/config.toml"

SCAN_PERIOD_SECONDS = {
    "hourly": 3_600,
    "daily": 86_400,
    "weekly": 604_800,
    "monthly": 2_592_000,
}


@dataclass
class ScanningConfig:
    parallel_hosts: int
    scan_period: str
    report_directory: Path | None = None
    initial_scan_delay_hours: float = 3.0

    @property
    def scan_period_seconds(self) -> int:
        return SCAN_PERIOD_SECONDS[self.scan_period]

    @property
    def initial_scan_delay_seconds(self) -> int:
        return int(self.initial_scan_delay_hours * 3600)


@dataclass
class LLMConfig:
    url: str
    access_token: str
    model: str
    threat_model_path: Path
    task_path: Path
    context_window_tokens: int = 120_000
    context_char_multiplier: float = 3.0
    request_timeout_seconds: float = 300.0
    max_tool_result_chars: int = 40_000

    @property
    def context_char_budget(self) -> int:
        return int(self.context_window_tokens * self.context_char_multiplier)


@dataclass
class SubagentConfig:
    """Delegation of focused investigations to short-lived sub-agents.

    Disabled by default: enabling it lets one scan issue up to
    `max_spawns * max_iterations` additional LLM round trips and tool calls.
    """

    enabled: bool = False
    max_spawns: int = 5
    max_iterations: int = 25


@dataclass
class ChatConfig:
    """Limits of one operator message in the interactive chat.

    With `auto_continue`, a reply without tool calls is not taken as the end of the
    turn right away: the model is asked whether it is done and may keep working, up to
    `max_auto_continues` times per operator message. Costs one extra LLM round trip
    per answer.
    """

    max_tool_rounds: int = 30
    auto_continue: bool = True
    max_auto_continues: int = 3


# Fixed file reads that some inspection tools perform on a minion. None of them
# happens unless the operator consents: either up front, by listing the entry in
# `salt.preapproved_file_reads`, or per call in the interactive chat.
KNOWN_FILE_READS = frozenset({"/etc/os-release", "/etc/passwd", "root-crontab"})


@dataclass
class SaltConfig:
    repo_path: Path
    preapproved_file_reads: frozenset[str] = frozenset()
    # Lets unattended scans and sub-agents read, grep and stat any file on a minion
    # without asking. The interactive chat still asks the operator per call.
    scan_file_reads: bool = False


@dataclass
class CeleryConfig:
    broker_url: str
    result_backend: str


@dataclass
class SmtpConfig:
    host: str
    port: int
    username: str
    password: str
    from_address: str
    to_address: str
    use_starttls: bool = True


@dataclass
class LookupConfig:
    """DNS and RDAP lookups the interactive chat runs from the Salt master.

    Every lookup is approved by the operator per call. `nameservers` replaces the
    system resolver, e.g. with an internal one, so queries for indicators do not
    leave through whatever /etc/resolv.conf points at.
    """

    nameservers: tuple[str, ...] = ()
    timeout_seconds: float = 10.0


DEFAULT_HISTORY_PATH = "/var/lib/salt-security-agent/history.db"


@dataclass
class HistoryConfig:
    """SQLite log of every scan, sub-agent and chat conversation."""

    enabled: bool = True
    database_path: Path = Path(DEFAULT_HISTORY_PATH)
    retention_days: float | None = None


@dataclass
class Config:
    scanning: ScanningConfig
    llm: LLMConfig
    salt: SaltConfig
    celery: CeleryConfig
    subagents: SubagentConfig = field(default_factory=SubagentConfig)
    smtp: SmtpConfig | None = None
    history: HistoryConfig = field(default_factory=HistoryConfig)
    lookups: LookupConfig = field(default_factory=LookupConfig)
    chat: ChatConfig = field(default_factory=ChatConfig)


def load_config(path: str | Path | None = None) -> Config:
    if path is None:
        path = os.environ.get(CONFIG_PATH_ENV_VAR, DEFAULT_CONFIG_PATH)
    with open(path, "rb") as f:
        raw = tomllib.load(f)

    s = raw["scanning"]
    l = raw["llm"]
    salt = raw["salt"]
    c = raw["celery"]

    scan_period = s["scan_period"]
    if scan_period not in SCAN_PERIOD_SECONDS:
        raise ValueError(
            f"scanning.scan_period must be one of {sorted(SCAN_PERIOD_SECONDS)}, "
            f"got {scan_period!r}"
        )

    smtp_cfg: SmtpConfig | None = None
    if "smtp" in raw:
        smtp = raw["smtp"]
        smtp_cfg = SmtpConfig(
            host=smtp["host"],
            port=int(smtp["port"]),
            username=smtp["username"],
            password=smtp["password"],
            from_address=smtp["from_address"],
            to_address=smtp["to_address"],
            use_starttls=bool(smtp.get("use_starttls", True)),
        )

    initial_scan_delay_hours = float(s.get("initial_scan_delay_hours", 3.0))
    if initial_scan_delay_hours < 0:
        raise ValueError(
            f"scanning.initial_scan_delay_hours must be non-negative, "
            f"got {initial_scan_delay_hours!r}"
        )

    sub = raw.get("subagents", {})
    subagent_cfg = SubagentConfig(
        enabled=bool(sub.get("enabled", False)),
        max_spawns=int(sub.get("max_spawns", 5)),
        max_iterations=int(sub.get("max_iterations", 25)),
    )
    if subagent_cfg.max_spawns < 1:
        raise ValueError(
            f"subagents.max_spawns must be at least 1, got {subagent_cfg.max_spawns!r}; "
            "set subagents.enabled = false to disable delegation"
        )
    if subagent_cfg.max_iterations < 1:
        raise ValueError(
            f"subagents.max_iterations must be at least 1, got {subagent_cfg.max_iterations!r}"
        )

    preapproved = salt.get("preapproved_file_reads", [])
    if not isinstance(preapproved, list) or not all(isinstance(p, str) for p in preapproved):
        raise ValueError("salt.preapproved_file_reads must be a list of strings")
    unknown = sorted(set(preapproved) - KNOWN_FILE_READS)
    if unknown:
        raise ValueError(
            f"salt.preapproved_file_reads contains unknown entries {unknown}; "
            f"allowed values are {sorted(KNOWN_FILE_READS)}"
        )
    scan_file_reads = salt.get("scan_file_reads", False)
    if not isinstance(scan_file_reads, bool):
        raise ValueError(
            f"salt.scan_file_reads must be true or false, got {scan_file_reads!r}"
        )

    hist = raw.get("history", {})
    retention_days = hist.get("retention_days")
    if retention_days is not None:
        retention_days = float(retention_days)
        if retention_days <= 0:
            raise ValueError(f"history.retention_days must be positive, got {retention_days!r}")
    history_cfg = HistoryConfig(
        enabled=bool(hist.get("enabled", True)),
        database_path=Path(hist.get("database_path", DEFAULT_HISTORY_PATH)),
        retention_days=retention_days,
    )

    lookups = raw.get("lookups", {})
    nameservers = lookups.get("nameservers", [])
    if not isinstance(nameservers, list) or not all(isinstance(n, str) for n in nameservers):
        raise ValueError("lookups.nameservers must be a list of IP address strings")
    for nameserver in nameservers:
        try:
            ipaddress.ip_address(nameserver)
        except ValueError:
            raise ValueError(
                f"lookups.nameservers entries must be IP addresses, got {nameserver!r}"
            ) from None
    lookup_timeout = float(lookups.get("timeout_seconds", 10.0))
    if lookup_timeout <= 0:
        raise ValueError(f"lookups.timeout_seconds must be positive, got {lookup_timeout!r}")
    lookup_cfg = LookupConfig(nameservers=tuple(nameservers), timeout_seconds=lookup_timeout)

    chat = raw.get("chat", {})
    chat_cfg = ChatConfig(
        max_tool_rounds=int(chat.get("max_tool_rounds", 30)),
        auto_continue=bool(chat.get("auto_continue", True)),
        max_auto_continues=int(chat.get("max_auto_continues", 3)),
    )
    if chat_cfg.max_tool_rounds < 1:
        raise ValueError(
            f"chat.max_tool_rounds must be at least 1, got {chat_cfg.max_tool_rounds!r}"
        )
    if chat_cfg.max_auto_continues < 0:
        raise ValueError(
            f"chat.max_auto_continues must be non-negative, got {chat_cfg.max_auto_continues!r}"
        )

    report_directory = s.get("report_directory")
    return Config(
        scanning=ScanningConfig(
            parallel_hosts=s["parallel_hosts"],
            scan_period=scan_period,
            report_directory=Path(report_directory) if report_directory else None,
            initial_scan_delay_hours=initial_scan_delay_hours,
        ),
        llm=LLMConfig(
            url=l["url"].rstrip("/"),
            access_token=l["access_token"],
            model=l["model"],
            threat_model_path=Path(l["threat_model_path"]),
            task_path=Path(l["task_path"]),
            context_window_tokens=int(l.get("context_window_tokens", 120_000)),
            context_char_multiplier=float(l.get("context_char_multiplier", 3.0)),
            request_timeout_seconds=float(l.get("request_timeout_seconds", 300.0)),
            max_tool_result_chars=int(l.get("max_tool_result_chars", 40_000)),
        ),
        salt=SaltConfig(
            repo_path=Path(salt["repo_path"]),
            preapproved_file_reads=frozenset(preapproved),
            scan_file_reads=scan_file_reads,
        ),
        celery=CeleryConfig(
            broker_url=c["broker_url"],
            result_backend=c["result_backend"],
        ),
        subagents=subagent_cfg,
        smtp=smtp_cfg,
        history=history_cfg,
        lookups=lookup_cfg,
        chat=chat_cfg,
    )
