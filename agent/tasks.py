from __future__ import annotations

import logging
from datetime import date

from agent.celery_app import app, cfg
from agent.history import KIND_SCAN, STATUS_FAILED, STATUS_RUNNING, Conversation, Recorder, open_store
from agent.llm_agent import resume_agent, run_agent
from agent.scheduler import (
    IN_PROGRESS_TTL,
    acquire_in_progress,
    in_progress_remaining,
    mark_scanned,
    pick_next_minion,
    refresh_in_progress,
    release_in_progress,
)
from agent.tools.minion_tools import get_processes

logger = logging.getLogger(__name__)

# How long to wait for workers to say whether they are still running a scan.
INSPECT_TIMEOUT_SECONDS = 2.0


@app.task(name="agent.tasks.dispatch_scans")
def dispatch_scans() -> None:
    minion = pick_next_minion(
        cfg.celery.broker_url,
        cfg.scanning.scan_period_seconds,
        cfg.scanning.initial_scan_delay_seconds,
    )
    if minion is None:
        logger.info("No minion available to scan (none overdue, all in progress, or none accepted).")
        return
    logger.info("Dispatching scan for minion: %s", minion)
    scan_minion.apply_async(args=[minion], expires=IN_PROGRESS_TTL)


class ScanRefused(Exception):
    """A scan must not be queued now."""


def _format_remaining(seconds: int) -> str:
    if seconds < 3600:
        return f"{max(1, seconds // 60)}m"
    if seconds < 86_400:
        hours, rest = divmod(seconds, 3600)
        return f"{hours}h{rest // 60:02d}m"
    days, rest = divmod(seconds, 86_400)
    return f"{days}d{rest // 3600:02d}h"


def enqueue_scan(minion: str, *, force: bool = False) -> str:
    """Queue a scan of `minion` now, unless one is already queued or running. Returns the task ID.

    Takes the same in-progress lock as `dispatch_scans`, so neither a second manual scan
    nor the scheduler can start another scan of this minion while it is pending. Unlike
    the scheduler's tasks, the task does not expire: `scan --all` can queue more work
    than the workers get through in days.
    """
    broker_url = cfg.celery.broker_url
    if not acquire_in_progress(broker_url, minion, force=force):
        remaining = in_progress_remaining(broker_url, minion)
        reason = f"a scan of {minion} is already queued or running"
        if remaining is not None:
            reason += f" (its lock expires in {_format_remaining(remaining)})"
        raise ScanRefused(reason)
    try:
        return scan_minion.apply_async(args=[minion]).id
    except Exception:
        if not force:
            release_in_progress(broker_url, minion)
        raise


def enqueue_scans(
    minions: list[str], *, force: bool = False
) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """Queue a scan of each minion. Returns (minion, task ID) and (minion, refusal) pairs."""
    enqueued: list[tuple[str, str]] = []
    refused: list[tuple[str, str]] = []
    for minion in minions:
        try:
            enqueued.append((minion, enqueue_scan(minion, force=force)))
        except ScanRefused as exc:
            refused.append((minion, str(exc)))
    return enqueued, refused


def _deliver(minion: str, report: str) -> None:
    mark_scanned(cfg.celery.broker_url, minion)
    logger.info("Scan complete for minion %s.", minion)
    if cfg.scanning.report_directory is not None:
        report_path = cfg.scanning.report_directory / date.today().isoformat() / f"{minion}.md"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(report, encoding="utf-8")
        logger.info("Wrote report for minion %s to %s.", minion, report_path)
    else:
        print(f"\n--- Report: {minion} ---\n\n{report}\n", flush=True)


@app.task(name="agent.tasks.scan_minion", bind=True, max_retries=2)
def scan_minion(self, minion: str) -> str:
    logger.info("Starting scan of minion: %s", minion)
    refresh_in_progress(cfg.celery.broker_url, minion)
    attempt = self.request.retries
    recorder = Recorder.start(
        open_store(cfg.history),
        KIND_SCAN,
        minion,
        task_id=self.request.id,
        model=cfg.llm.model,
        title="scan" if attempt == 0 else f"scan (retry {attempt})",
    )
    try:
        processes = get_processes(minion)
        report = run_agent(
            minion=minion,
            processes=processes,
            llm_cfg=cfg.llm,
            salt_cfg=cfg.salt,
            smtp_cfg=cfg.smtp,
            subagent_cfg=cfg.subagents,
            recorder=recorder,
        )
        _deliver(minion, report)
        return report
    except Exception as exc:
        logger.exception("Scan failed for minion %s: %s", minion, exc)
        recorder.finish(STATUS_FAILED, error=f"{type(exc).__name__}: {exc}")
        raise self.retry(exc=exc, countdown=60)


@app.task(name="agent.tasks.resume_scan", bind=True)
def resume_scan(self, conversation_id: int, expected_task_id: str | None) -> str:
    """Continue a recorded scan whose worker stopped. Not retried: resume it again instead."""
    store = open_store(cfg.history)
    if store is None:
        raise RuntimeError("conversation history is unavailable; cannot resume a scan")
    conversation = store.get_conversation(conversation_id)
    if conversation is None or not store.claim_running(conversation_id, expected_task_id, self.request.id):
        logger.warning("Scan %s was deleted, finished or resumed elsewhere; not resuming it.", conversation_id)
        return ""
    minion = conversation.minion
    logger.info("Resuming scan %s of minion %s.", conversation_id, minion)
    refresh_in_progress(cfg.celery.broker_url, minion)
    recorder = Recorder.attach(store, conversation_id)
    try:
        report = resume_agent(
            conversation,
            store,
            llm_cfg=cfg.llm,
            salt_cfg=cfg.salt,
            smtp_cfg=cfg.smtp,
            subagent_cfg=cfg.subagents,
            recorder=recorder,
        )
    except Exception as exc:
        logger.exception("Resumed scan %s of minion %s failed: %s", conversation_id, minion, exc)
        recorder.finish(STATUS_FAILED, error=f"{type(exc).__name__}: {exc}")
        raise
    _deliver(minion, report)
    return report


class ResumeRefused(Exception):
    """The scan must not, or cannot, be resumed now."""


def request_resume(conversation: Conversation) -> str:
    """Queue `resume_scan` for a scan left `running`, after making sure no worker still runs it."""
    if conversation.kind != KIND_SCAN or conversation.status != STATUS_RUNNING:
        raise ResumeRefused("only scans that are still marked running can be resumed")
    task_id = conversation.task_id
    replies = app.control.inspect(timeout=INSPECT_TIMEOUT_SECONDS).query_task(*([task_id] if task_id else []))
    if not replies:
        raise ResumeRefused("no worker answered; start a worker first")
    for worker, tasks in replies.items():
        if task_id and task_id in (tasks or {}):
            raise ResumeRefused(f"its task is still active on {worker}")
    result = resume_scan.apply_async(args=[conversation.id, task_id])
    return f"resume of scan #{conversation.id} queued (task {result.id})"
