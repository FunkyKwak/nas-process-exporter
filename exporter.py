
cat > exporter.py <<'PY'
#!/usr/bin/env python3

import os
import re
import time
import json
from collections import defaultdict
from prometheus_client import start_http_server, Gauge

PROC = "/host/proc"
PORT = 9105
INTERVAL = 30

PSS = Gauge(
    "nas_process_pss_bytes",
    "Proportional memory used by host processes",
    ["application", "process"]
)
RSS = Gauge(
    "nas_process_rss_bytes",
    "Resident memory used by host processes",
    ["application", "process"]
)
COUNT = Gauge(
    "nas_process_count",
    "Number of processes grouped by application",
    ["application"]
)
SCRAPE_OK = Gauge(
    "nas_process_exporter_scrape_success",
    "Whether the last process collection succeeded"
)


CONFIG_PATH = os.path.join(os.path.dirname(__file__), "config.json")
def load_vm_names():
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            config = json.load(f)
        return config.get("vm_names", {})
    except FileNotFoundError:
        print(f"Configuration absente : {CONFIG_PATH}", flush=True)
        return {}
VM_NAMES = load_vm_names()

def read_text(path):
    try:
        with open(path, "r", errors="replace") as f:
            return f.read()
    except (OSError, PermissionError):
        return ""


def get_application(pid, cgroup, comm, exe):
    # Containers are already monitored by cAdvisor.
    if re.search(r"(^|:)\/docker\/", cgroup):
        return None

    # Virtual machines managed by Synology VMM.
    match = re.search(r"qemu-\d+-([0-9a-f-]{36})", cgroup)
    if match:
        uuid = match.group(1)
        return VM_NAMES.get(uuid, "Virtual Machine")

    # Synology package services.
    match = re.search(r"pkgctl-([^/\s:]+?)\.service", cgroup)
    if match:
        package = match.group(1)
        if package == "SurveillanceStation":
            return "Surveillance Station"
        return package

    # Some DSM services do not have a dedicated package cgroup.
    if comm.startswith("synoindex"):
        return "Synology Indexing"

    # Fallback: identify applications from their executable path.
    match = re.search(r"/var/packages/([^/]+)/", exe)
    if match:
        package = match.group(1)
        if package == "SurveillanceStation":
            return "Surveillance Station"
        return package

    return "DSM / System"


def read_memory(pid):
    """Return PSS and RSS in bytes, from /proc/PID/smaps."""
    pss_kb = 0
    rss_kb = 0
    found = False

    try:
        with open(f"{PROC}/{pid}/smaps", "r", errors="replace") as f:
            for line in f:
                if line.startswith("Pss:"):
                    pss_kb += int(line.split()[1])
                    found = True
                elif line.startswith("Rss:"):
                    rss_kb += int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None

    if not found:
        return None

    return pss_kb * 1024, rss_kb * 1024


def collect():
    pss_values = defaultdict(int)
    rss_values = defaultdict(int)
    process_counts = defaultdict(int)

    scanned = 0

    try:
        entries = os.listdir(PROC)

        for pid in entries:
            if not pid.isdigit():
                continue

            base = f"{PROC}/{pid}"
            cgroup = read_text(f"{base}/cgroup")
            if not cgroup:
                continue

            comm = read_text(f"{base}/comm").strip() or "unknown"
            exe = ""

            try:
                exe = os.readlink(f"{base}/exe")
            except OSError:
                pass

            application = get_application(pid, cgroup, comm, exe)
            if application is None:
                continue

            memory = read_memory(pid)
            if memory is None:
                continue

            pss_bytes, rss_bytes = memory
            key = (application, comm)

            pss_values[key] += pss_bytes
            rss_values[key] += rss_bytes
            process_counts[application] += 1
            scanned += 1

        # Remove old series, notably those belonging to stopped processes.
        PSS.clear()
        RSS.clear()
        COUNT.clear()

        for (application, process), value in pss_values.items():
            PSS.labels(application, process).set(value)
            RSS.labels(application, process).set(rss_values[(application, process)])

        for application, count in process_counts.items():
            COUNT.labels(application).set(count)

        SCRAPE_OK.set(1)
        print(f"Collection OK: {scanned} processes", flush=True)

    except Exception as error:
        SCRAPE_OK.set(0)
        print(f"Collection error: {error}", flush=True)


if __name__ == "__main__":
    start_http_server(PORT)
    print(f"NAS Process Exporter listening on port {PORT}", flush=True)

    while True:
        collect()
        time.sleep(INTERVAL)
PY
