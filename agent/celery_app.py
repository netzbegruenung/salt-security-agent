from __future__ import annotations

from celery import Celery
from celery.schedules import schedule

from agent.config import load_config

cfg = load_config()

app = Celery("salt-security-agent")

app.conf.update(
    broker_url=cfg.celery.broker_url,
    result_backend=cfg.celery.result_backend,
    worker_concurrency=cfg.scanning.parallel_hosts,
    # Scans are long. A worker should not hold queued scans back while it is busy; and
    # the Redis broker hands a reserved but unstarted task to another worker once it has
    # waited longer than the visibility timeout (default 1 hour), which runs it twice.
    worker_prefetch_multiplier=1,
    broker_transport_options={"visibility_timeout": 12 * 3600},
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    beat_schedule={
        "dispatch-scans": {
            "task": "agent.tasks.dispatch_scans",
            "schedule": schedule(run_every=300),
        },
    },
)

app.autodiscover_tasks(["agent"])
