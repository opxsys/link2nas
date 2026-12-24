"""HTTP measurements against gunicorn with one sync worker (the shipped default).

Two conditions, always reported apart:
- "http-default-timeout": no -t option, so gunicorn's 30 s worker timeout applies.
- "http": -t BENCH_GUNICORN_TIMEOUT, so that slow responses can be measured at all.
"""
import json
import os
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

from guard import PAGE_CALLS, STATE, record

BASE = os.environ["BASE_URL"]
TIMEOUT = int(os.environ["BENCH_GUNICORN_TIMEOUT"])
MAX_SECONDS = float(os.environ["BENCH_HTTP_MAX_SECONDS"])
TICK = os.sysconf("SC_CLK_TCK")
GUNICORN = os.path.join(os.path.dirname(sys.executable), "gunicorn")


def get(url, token):
    request = urllib.request.Request(BASE + url, headers={"X-Api-Key": token, "Accept-Encoding": "gzip"})
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            size = len(response.read())
            return time.perf_counter() - start, size, response.status, response.headers.get("Content-Encoding")
    except urllib.error.HTTPError as error:
        return time.perf_counter() - start, 0, error.code, None


class Server:
    def __init__(self, *options):
        self.options = options

    def __enter__(self):
        self.process = subprocess.Popen(
            [GUNICORN, "-w", "1", *self.options, "-b", BASE.removeprefix("http://"), "app:create_app()"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(150):
            try:
                urllib.request.urlopen(BASE + "/health", timeout=1).close()
                break
            except OSError:
                time.sleep(0.2)
        else:
            raise SystemExit("gunicorn did not start")
        return self

    def worker(self):
        with open(f"/proc/{self.process.pid}/task/{self.process.pid}/children") as handle:
            return int(handle.read().split()[0])

    def __exit__(self, *error):
        self.process.terminate()
        self.process.wait()


def cpu_seconds(pid):
    with open(f"/proc/{pid}/stat") as handle:
        values = handle.read().rsplit(") ", 1)[1].split()
    return (int(values[11]) + int(values[12])) / TICK


def memory_mb(pid, key):
    with open(f"/proc/{pid}/status") as handle:
        return round(int(next(line for line in handle if line.startswith(key)).split()[1]) / 1024)


def internal_list_seconds():
    with open(os.environ["BENCH_RESULTS"], encoding="utf-8") as handle:
        rows = [json.loads(line) for line in handle]
    return {r["size"]: r["total_ms"] / 1000 for r in rows
            if r["phase"] == "internal" and r["call"] == "list"}


def measure(size, user):
    token = user["token"]
    with Server("-t", str(TIMEOUT)) as server:
        pid = server.worker()
        idle = memory_mb(pid, "VmRSS")
        runs = 7 if size <= 100 else (5 if size <= 1000 else 3)
        before = cpu_seconds(pid)
        samples = [get("/api/v2/jobs", token) for _ in range(runs)]
        cpu = (cpu_seconds(pid) - before) / runs
        assert all(s[2] == 200 for s in samples), samples
        peak = memory_mb(pid, "VmHWM")
        # A one-job request sent while the single worker is serving the list.
        listing = threading.Thread(target=get, args=("/api/v2/jobs", token))
        listing.start()
        time.sleep(0.1 if samples[0][0] > 0.2 else samples[0][0] / 4)
        blocked = get(f"/api/v2/jobs/{user['job']}", token)[0]
        listing.join()
        control = statistics.median(get("/api/v2/system/control-center", token)[0] for _ in range(3))
    record("http", size=size, gunicorn_timeout_s=TIMEOUT, runs=runs,
           list_median_ms=round(statistics.median(s[0] for s in samples) * 1000),
           list_max_ms=round(max(s[0] for s in samples) * 1000), bytes=samples[0][1],
           content_encoding=samples[0][3], cpu_s=round(cpu, 3), rss_idle_mb=idle, rss_peak_mb=peak,
           detail_while_busy_ms=round(blocked * 1000), control_center_ms=round(control * 1000))


def measure_pages(size, user, runs=20):
    """A fresh worker serving only pages, so that its peak memory is theirs."""
    token = user["token"]
    with Server("-t", str(TIMEOUT)) as server:
        pid = server.worker()
        idle = memory_mb(pid, "VmRSS")
        for name, url in PAGE_CALLS.items():
            before = cpu_seconds(pid)
            samples = [get(url, token) for _ in range(runs)]
            if samples[0][2] == 404:
                continue
            assert all(s[2] == 200 for s in samples), samples
            record("http-page", size=size, call=name, runs=runs,
                   median_ms=round(statistics.median(s[0] for s in samples) * 1000, 1),
                   max_ms=round(max(s[0] for s in samples) * 1000, 1), bytes=samples[0][1],
                   cpu_ms=round((cpu_seconds(pid) - before) / runs * 1000, 1),
                   rss_idle_mb=idle, rss_peak_mb=memory_mb(pid, "VmHWM"))


def main():
    with open(STATE, encoding="utf-8") as handle:
        state = json.load(handle)
    internal = internal_list_seconds()
    for key, user in state.items():
        size = int(key)
        with Server():
            seconds, _, status, _ = get("/api/v2/jobs", user["token"])
        record("http-default-timeout", size=size, status=status, seconds=round(seconds, 2))
        measure_pages(size, user)
        if internal[size] > MAX_SECONDS:
            record("http", size=size, skipped=f"internal call over {MAX_SECONDS:.0f} s")
            continue
        measure(size, user)


main()
