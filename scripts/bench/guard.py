"""Refuse to run outside the throwaway instance created by run.sh."""
import json
import os
import re
import sys

work = os.environ.get("BENCH_WORK", "")
base = os.environ.get("BASE_URL", "")
database = os.environ.get("V2_SQLITE_PATH", "")

if (not work or not database.startswith(work + os.sep)
        or not re.fullmatch(r"http://127\.0\.0\.1:(?!5000$)\d+", base)
        or os.path.exists(".env")):
    sys.exit("[KO] Start the benchmarks with scripts/bench/run.sh")

BACKEND = os.environ["V2_DATABASE_BACKEND"]
STATE = os.environ["BENCH_STATE"]


def record(phase: str, **values) -> None:
    line = json.dumps({"phase": phase, "backend": BACKEND, **values})
    with open(os.environ["BENCH_RESULTS"], "a", encoding="utf-8") as handle:
        handle.write(line + "\n")
    print(line, flush=True)
