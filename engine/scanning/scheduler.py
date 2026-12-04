"""Background real-time scanning (runs inside the Flask process)."""
from datetime import datetime, timedelta

from apscheduler.schedulers.background import BackgroundScheduler

from console import log
from live_scanner import run_scan


def start_scheduler(app):
    if not app.config.get('ENABLE_SCHEDULER'):
        log('SCHED', 'scheduler disabled (ENABLE_SCHEDULER=false) - use the Scan Now button', 'warn')
        return None
    minutes = app.config.get('SCAN_INTERVAL_MINUTES', 30)
    sched = BackgroundScheduler(daemon=True)
    sched.add_job(lambda: run_scan(app, trigger='scheduler'), 'interval', minutes=minutes,
                  id='scan_all', max_instances=1, coalesce=True,
                  next_run_time=datetime.now() + timedelta(seconds=10))
    sched.start()
    log('SCHED', f'real-time scanning ON: first scan in 10 s, then every {minutes} minute(s)', 'ok')
    return sched
