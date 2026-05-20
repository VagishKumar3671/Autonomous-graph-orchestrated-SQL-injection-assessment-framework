import subprocess
import logging
import tempfile
import shutil

logger = logging.getLogger(__name__)


def run_sqlmap(url, cookie_string="", method="GET", post_data="", timeout=120, risk=2, level=3):
    output_dir = tempfile.mkdtemp(prefix="sqlmap_")
    cmd = [
        "sqlmap", "-u", url,
        "--batch",
        f"--risk={risk}",
        f"--level={level}",
        "--threads=4",
        "--timeout=15",        # per-request timeout (reduced from 30)
        "--time-sec=3",        # sleep delay for time-based (reduced from default 5)
        "--technique=BEUST",   # all techniques: Boolean, Error, Union, Stacked, Time
        "--smart",             # heuristic pre-check before full scan
        f"--output-dir={output_dir}",
        "--flush-session",
        "--disable-coloring",
    ]
    if cookie_string:
        cmd.extend(["--cookie", cookie_string])
    if method == "POST" and post_data:
        cmd.extend(["--data", post_data])
    if method == "POST" and not post_data:
        cmd.append("--forms")

    logger.info(f"[SQLMAP] Scanning: {url} (risk={risk}, level={level})")
    stdout = ""
    stderr = ""
    returncode = -1
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        stdout = result.stdout
        stderr = result.stderr
        returncode = result.returncode
    except subprocess.TimeoutExpired as e:
        # Capture whatever output was produced before timeout
        stdout = e.stdout.decode("utf-8", errors="replace") if e.stdout else ""
        stderr = e.stderr.decode("utf-8", errors="replace") if e.stderr else ""
        logger.warning(f"[SQLMAP] Timeout {timeout}s: {url} (partial output: {len(stdout)} chars)")
    except FileNotFoundError:
        logger.error("[SQLMAP] Not installed. pip install sqlmap")
        return {"stdout": "", "stderr": "not found", "returncode": -1, "is_vulnerable": False, "url": url}
    finally:
        shutil.rmtree(output_dir, ignore_errors=True)

    is_vuln = any(x in stdout for x in [
        "is vulnerable",
        "sqlmap identified the following injection point",
        "Type: ",
        "Parameter: ",
    ])
    logger.info(f"[SQLMAP] Done (vulnerable={is_vuln}, output={len(stdout)} chars)")
    return {"stdout": stdout, "stderr": stderr, "returncode": returncode, "is_vulnerable": is_vuln, "url": url}
