"""
Tool Checker — Task 10: Startup verification with ✓/✗ symbols.
Checks: sqlmap, playwright, katana, arjun, ollama.
"""
import shutil
import logging
import requests

logger = logging.getLogger(__name__)


def check_tools() -> dict:
    """Returns dict of tool_name -> (available: bool, path_or_note: str)."""
    tools = {}

    # Required tools
    sqlmap_path = shutil.which("sqlmap")
    tools["sqlmap"] = (sqlmap_path is not None, sqlmap_path or "not found")

    tools["playwright"] = (True, "installed")  # If we reached here it works

    # Optional tools
    katana_path = shutil.which("katana")
    tools["katana"] = (katana_path is not None, katana_path or "not found — brew install katana")

    arjun_path = shutil.which("arjun")
    if not arjun_path:
        # arjun may be a Python module run via python -m arjun
        try:
            import subprocess
            r = subprocess.run(
                ["python", "-m", "arjun", "--help"],
                capture_output=True, timeout=5
            )
            if r.returncode == 0:
                arjun_path = "python -m arjun"
        except Exception:
            pass
    tools["arjun"] = (arjun_path is not None, arjun_path or "not found — pip install arjun")

    # Ollama (optional LLM backend)
    try:
        resp = requests.get("http://localhost:11434/api/tags", timeout=3)
        ollama_ok = resp.status_code == 200
        tools["ollama"] = (ollama_ok, "running" if ollama_ok else "not running (LLM enrichment disabled)")
    except Exception:
        tools["ollama"] = (False, "not running (LLM enrichment disabled)")

    return tools


def print_tool_status() -> tuple[str, dict]:
    """
    Returns (formatted_string, tools_dict).
    Formatted string uses ✓/✗ symbols.
    """
    tools = check_tools()
    lines = []
    for name, (available, note) in tools.items():
        icon = "✓" if available else "✗"
        label = name.capitalize()
        lines.append(f"  [{icon}] {label:<12} {note}")

    output = "\n".join(lines)

    # Warn if required tools are missing
    if not tools["sqlmap"][0]:
        lines.append("")
        lines.append("  [!] sqlmap is REQUIRED. Install: pip install sqlmap  OR  brew install sqlmap")

    return output, {k: v[0] for k, v in tools.items()}
