from __future__ import annotations

import logging
import os
import subprocess
import sys

import click

from agent.config import CONFIG_PATH_ENV_VAR, DEFAULT_CONFIG_PATH


@click.group()
def cli() -> None:
    """Salt Security Agent — LLM-powered security scanning for Saltstack environments."""


@cli.command()
@click.option("--config", default=DEFAULT_CONFIG_PATH, show_default=True, help="Path to config file.")
@click.option("--loglevel", default="INFO", show_default=True, help="Log level.")
def worker(config: str, loglevel: str) -> None:
    """Start the Celery worker."""
    os.environ[CONFIG_PATH_ENV_VAR] = config
    from agent.config import load_config  # noqa: F401 — side-effect: validates config early
    load_config()

    cmd = [
        sys.executable, "-m", "celery",
        "-A", "agent.celery_app.app",
        "worker",
        f"--loglevel={loglevel}",
    ]
    subprocess.run(cmd, check=True)


@cli.command()
@click.option("--config", default=DEFAULT_CONFIG_PATH, show_default=True, help="Path to config file.")
@click.option("--loglevel", default="INFO", show_default=True, help="Log level.")
@click.option(
    "--schedule",
    default=None,
    help="Path of the Beat schedule database (default: celerybeat-schedule in the working directory).",
)
def beat(config: str, loglevel: str, schedule: str | None) -> None:
    """Start the Celery Beat scheduler."""
    os.environ[CONFIG_PATH_ENV_VAR] = config
    from agent.config import load_config  # noqa: F401
    load_config()

    cmd = [
        sys.executable, "-m", "celery",
        "-A", "agent.celery_app.app",
        "beat",
        f"--loglevel={loglevel}",
    ]
    if schedule:
        cmd.append(f"--schedule={schedule}")
    subprocess.run(cmd, check=True)


@cli.command()
@click.argument("minion", required=False)
@click.option("--all", "scan_all", is_flag=True, help="Scan all accepted minions.")
@click.option(
    "--missing",
    is_flag=True,
    help="Scan accepted minions that have no scan in the conversation history yet.",
)
@click.option("--config", default=DEFAULT_CONFIG_PATH, show_default=True, help="Path to config file.")
@click.option("--force", is_flag=True, help="Queue the scan even if one is already queued or running.")
def scan(minion: str | None, scan_all: bool, missing: bool, config: str, force: bool) -> None:
    """Scan a specific MINION immediately (enqueued via Celery)."""
    os.environ[CONFIG_PATH_ENV_VAR] = config

    if sum((bool(minion), scan_all, missing)) > 1:
        raise click.UsageError("Pass only one of MINION, --all and --missing.")
    if not (minion or scan_all or missing):
        raise click.UsageError("Provide a MINION argument or use --all or --missing.")

    store = None
    if missing:
        from agent.config import load_config

        store = _open_history_store(load_config(), required=True)

    from agent.tasks import enqueue_scans
    from agent.scheduler import _list_accepted_minions

    minions = _list_accepted_minions()

    if scan_all or missing:
        if not minions:
            click.echo("No accepted minions found.")
            return
        if missing:
            scanned = store.scanned_minions()
            minions = [m for m in minions if m not in scanned]
            if not minions:
                click.echo("Every accepted minion already has a scan in the history.")
                return
        enqueued, refused = enqueue_scans(minions, force=force)
        for m, task_id in enqueued:
            click.echo(f"{m}: enqueued (task ID: {task_id})")
        for m, reason in refused:
            click.echo(f"{m}: skipped, {reason}")
        click.echo(f"Enqueued {len(enqueued)} scan task(s).")
        return

    if minion not in minions:
        raise click.BadParameter(
            f"Minion '{minion}' is not in the list of accepted minions.",
            param_hint="MINION",
        )

    enqueued, refused = enqueue_scans([minion], force=force)
    if refused:
        raise click.ClickException(f"{refused[0][1]}; pass --force to queue it anyway.")
    click.echo(f"Task enqueued. ID: {enqueued[0][1]}")


def _route_logs_away_from_terminal(log_file: str | None) -> None:
    """The TUI owns the screen: anything logged to stderr would corrupt it."""
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
    if log_file:
        handler = logging.FileHandler(log_file)
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
        root.addHandler(handler)
        root.setLevel(logging.INFO)
    else:
        root.addHandler(logging.NullHandler())


def _open_history_store(cfg, *, required: bool):
    from agent.history import open_store

    if not cfg.history.enabled:
        if required:
            raise click.ClickException("Conversation history is disabled ([history] enabled = false).")
        return None
    # Catch open_store's warning so it can be shown before the TUI takes the screen.
    captured: list[str] = []

    class _Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            captured.append(record.getMessage())

    history_logger = logging.getLogger("agent.history")
    capture = _Capture(logging.WARNING)
    history_logger.addHandler(capture)
    try:
        store = open_store(cfg.history)
    finally:
        history_logger.removeHandler(capture)
    if store is None:
        reason = captured[-1] if captured else f"cannot open {cfg.history.database_path}"
        if required:
            raise click.ClickException(reason)
        click.echo(f"warning: {reason}; this chat will not be recorded.", err=True)
        click.pause("Press any key to continue…", err=True)
    return store


def _minion_verifier(skip_key_check: bool):
    if skip_key_check:
        return None

    def verify(minion: str) -> None:
        from agent.scheduler import _list_accepted_minions

        if minion not in _list_accepted_minions():
            raise click.BadParameter(
                f"Minion '{minion}' is not in the list of accepted minions.",
                param_hint="MINION",
            )

    return verify


def _resume_scan(conversation):
    """Ask the workers to continue a stuck scan; imported lazily so chats need no broker."""
    from agent.tasks import request_resume

    return request_resume(conversation)


def _list_minions() -> list[str]:
    from agent.scheduler import _list_accepted_minions

    return _list_accepted_minions()


def _start_scan(minion: str | None) -> str:
    """Queue a scan from the TUI; None scans every accepted minion. Returns a status line or raises."""
    from agent.tasks import ScanRefused, enqueue_scans

    minions = [minion] if minion is not None else _list_minions()
    if not minions:
        raise ScanRefused("no accepted minions found")
    enqueued, refused = enqueue_scans(minions)
    if minion is not None:
        if refused:
            raise ScanRefused(refused[0][1])
        return f"scan of {minion} queued (task {enqueued[0][1]})"
    if not enqueued:
        raise ScanRefused(f"nothing queued: all {len(refused)} minion(s) already have a scan queued or running")
    message = f"{len(enqueued)} scan(s) queued"
    if refused:
        skipped = ", ".join(m for m, _ in refused[:5]) + (", …" if len(refused) > 5 else "")
        message += f"; {len(refused)} skipped, already queued or running: {skipped}"
    return message


@cli.command()
@click.argument("minion", required=False)
@click.option("--resume", "resume_id", type=int, default=None, help="Continue the chat with this conversation ID.")
@click.option("--config", default=DEFAULT_CONFIG_PATH, show_default=True, help="Path to config file.")
@click.option("--log-file", default=None, help="Write agent logs here instead of discarding them.")
@click.option("--skip-key-check", is_flag=True, help="Do not check the minion against salt-key.")
def chat(
    minion: str | None,
    resume_id: int | None,
    config: str,
    log_file: str | None,
    skip_key_check: bool,
) -> None:
    """Investigate MINION interactively in a terminal chat.

    Unlike a scan, this session can read arbitrary files from the minion — every such
    call has to be approved by you before it runs. Without MINION, the conversation list
    opens: start new chats and scans there, or review and continue past ones. --resume
    continues a past chat directly.
    """
    os.environ[CONFIG_PATH_ENV_VAR] = config

    from agent.config import load_config

    cfg = load_config()
    if minion and resume_id is not None:
        raise click.UsageError("Pass either MINION or --resume, not both.")

    verify = _minion_verifier(skip_key_check)
    store = _open_history_store(cfg, required=minion is None)

    from agent.chat import ChatSession, ResumeError

    session = None
    if minion:
        if verify is not None:
            verify(minion)
    elif resume_id is not None:
        conversation = store.get_conversation(resume_id)
        if conversation is None:
            raise click.ClickException(f"No conversation with ID {resume_id}.")
        if verify is not None:
            verify(conversation.minion)

    _route_logs_away_from_terminal(log_file)

    if minion:
        session = ChatSession(
            minion=minion,
            llm_cfg=cfg.llm,
            salt_cfg=cfg.salt,
            store=store,
            lookup_cfg=cfg.lookups,
            chat_cfg=cfg.chat,
        )
    elif resume_id is not None:
        try:
            session = ChatSession.resume(
                store, resume_id, cfg.llm, cfg.salt, cfg.lookups, cfg.chat
            )
        except ResumeError as exc:
            raise click.ClickException(str(exc)) from exc

    from agent.tui.app import ChatApp, run_app

    run_app(
        ChatApp(
            store,
            cfg.llm,
            cfg.salt,
            lookup_cfg=cfg.lookups,
            chat_cfg=cfg.chat,
            session=session,
            verify_minion=verify,
            resume_scan=_resume_scan,
            list_minions=None if skip_key_check else _list_minions,
            start_scan=_start_scan,
        )
    )


@cli.command()
@click.option("--minion", default=None, help="Only conversations whose minion ID contains this.")
@click.option("--since", default=None, help="Time filter: 24h, 7d, today, 2026-11-30, 2026-11-01..2026-11-15.")
@click.option(
    "--kind",
    type=click.Choice(["chat", "scan", "subagent"]),
    default=None,
    help="Only this kind of conversation.",
)
@click.option("--config", default=DEFAULT_CONFIG_PATH, show_default=True, help="Path to config file.")
@click.option("--log-file", default=None, help="Write agent logs here instead of discarding them.")
@click.option("--skip-key-check", is_flag=True, help="Do not check minions against salt-key when resuming.")
def history(
    minion: str | None,
    since: str | None,
    kind: str | None,
    config: str,
    log_file: str | None,
    skip_key_check: bool,
) -> None:
    """Search and review past scans and chats.

    Scans and sub-agent runs open read-only; chats can be continued.
    """
    os.environ[CONFIG_PATH_ENV_VAR] = config

    from agent.config import load_config

    cfg = load_config()
    store = _open_history_store(cfg, required=True)
    query = " ".join(part for part in (minion, since, f"kind:{kind}" if kind else None) if part)

    _route_logs_away_from_terminal(log_file)

    from agent.tui.app import ChatApp, run_app

    run_app(
        ChatApp(
            store,
            cfg.llm,
            cfg.salt,
            lookup_cfg=cfg.lookups,
            chat_cfg=cfg.chat,
            history_query=query,
            verify_minion=_minion_verifier(skip_key_check),
            resume_scan=_resume_scan,
            list_minions=None if skip_key_check else _list_minions,
            start_scan=_start_scan,
        )
    )


@cli.command("flush-queue")
@click.option("--config", default=DEFAULT_CONFIG_PATH, show_default=True, help="Path to config file.")
@click.option("--yes", is_flag=True, help="Skip confirmation prompt.")
def flush_queue(config: str, yes: bool) -> None:
    """Discard all queued tasks from the Celery broker."""
    os.environ[CONFIG_PATH_ENV_VAR] = config

    from agent.celery_app import app, cfg
    from agent.scheduler import release_queued_locks

    if not yes:
        click.confirm("Discard all queued tasks?", abort=True)

    purged = app.control.purge()
    click.echo(f"Purged {purged} task(s) from the queue.")
    released = release_queued_locks(cfg.celery.broker_url)
    click.echo(f"Released the locks of {released} queued scan(s).")
