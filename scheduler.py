"""Run immediately, then every 20 minutes, without overlapping checks."""
import logging
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time

INTERVAL = 20 * 60


def next_deadline(previous, now):
    """Preserve the cadence; skip missed ticks instead of replaying them."""
    return previous + (max(0, int((now - previous) // INTERVAL)) + 1) * INTERVAL


def main():
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s',
                        datefmt='%Y-%m-%d %H:%M:%S')
    stopped = threading.Event()
    child = None

    def stop(signum, frame):
        stopped.set()
        if child is not None and child.poll() is None:
            child.terminate()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    command = [sys.executable, str(Path(__file__).with_name('enforcer.py')), *sys.argv[1:]]
    deadline = time.monotonic()
    while not stopped.is_set():
        logging.info('Starting enforcement check')
        child = subprocess.Popen(command)
        # Handle a stop signal arriving between the loop check and process creation.
        if stopped.is_set():
            child.terminate()
        code = child.wait()
        child = None
        if stopped.is_set():
            break
        if code:
            logging.error('Check exited with status %s; next attempt in the next scheduled slot', code)
        deadline = next_deadline(deadline, time.monotonic())
        stopped.wait(max(0, deadline - time.monotonic()))
    logging.info('Scheduler stopped')


if __name__ == '__main__':
    main()
