import asyncio
import logging
from langgraph.graph import StateGraph, END
from graph.state import PipelineState
from nodes.auth import authenticate
from nodes.crawl import crawl
from nodes.extract import extract_candidates
from nodes.scan import scan_endpoints
from nodes.validate import validate_findings
from nodes.deep_scan import deep_scan
from nodes.report import generate_report
from tools.playwright_runner import PlaywrightRunner
from tools.llm_enrichment import enrich_findings

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S")
logger = logging.getLogger(__name__)

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_runner = None
_loop = None

def _get_runner():
    global _runner
    if _runner is None:
        _runner = PlaywrightRunner()
    return _runner

def _get_loop():
    global _loop
    if _loop is None or _loop.is_closed():
        _loop = asyncio.new_event_loop()
    return _loop

def _run_async(coro):
    return _get_loop().run_until_complete(coro)

def auth_node(state):
    logger.info("=" * 50)
    logger.info("STEP 1: Authentication")
    logger.info("=" * 50)
    return _run_async(authenticate(state, _get_runner()))

def crawl_node(state):
    logger.info("=" * 50)
    logger.info("STEP 2: Crawling & Discovery")
    logger.info("=" * 50)
    return _run_async(crawl(state, _get_runner(), state.get("_crawl_depth", 3), state.get("_max_pages", 100)))

def extract_node(state):
    logger.info("=" * 50)
    logger.info("STEP 3: Extracting Candidates")
    logger.info("=" * 50)
    return extract_candidates(state)

def scan_node(state):
    logger.info("=" * 50)
    logger.info("STEP 4: SQL Injection Scanning (parallel)")
    logger.info("=" * 50)
    return scan_endpoints(state)

def validate_node(state):
    logger.info("=" * 50)
    logger.info("STEP 5: Validating Findings")
    logger.info("=" * 50)
    return validate_findings(state)

def deep_scan_node(state):
    logger.info("=" * 50)
    logger.info("STEP 5b: Deep Scan (retry unconfirmed)")
    logger.info("=" * 50)
    return deep_scan(state)

def enrich_node(state):
    logger.info("=" * 50)
    logger.info("STEP 6: LLM Enrichment")
    logger.info("=" * 50)
    findings = state.get("findings", [])
    enriched = enrich_findings(findings)
    return {"findings": enriched, "current_step": "report"}

def report_node(state):
    logger.info("=" * 50)
    logger.info("STEP 7: Generating Report")
    logger.info("=" * 50)
    return generate_report(state)

def route_after_auth(state):
    return "abort" if state.get("should_abort") else "continue"

def route_after_validate(state):
    findings = state.get("findings", [])
    if not findings:
        return "enrich"
    unconfirmed = [f for f in findings if f["status"] != "CONFIRMED"]
    if unconfirmed:
        logger.info(f"[ROUTE] {len(unconfirmed)} unconfirmed -> deep_scan")
        return "deep_scan"
    logger.info("[ROUTE] All CONFIRMED -> enrich")
    return "enrich"

def abort_node(state):
    logger.error(f"Aborted: {state.get('auth_error', 'Unknown')}")
    return {"current_step": "aborted"}

def build_graph():
    g = StateGraph(PipelineState)
    g.add_node("authenticate", auth_node)
    g.add_node("crawl", crawl_node)
    g.add_node("extract", extract_node)
    g.add_node("scan", scan_node)
    g.add_node("validate", validate_node)
    g.add_node("deep_scan", deep_scan_node)
    g.add_node("enrich", enrich_node)
    g.add_node("report", report_node)
    g.add_node("abort", abort_node)

    g.set_entry_point("authenticate")
    g.add_conditional_edges("authenticate", route_after_auth, {"continue": "crawl", "abort": "abort"})
    g.add_edge("crawl", "extract")
    g.add_edge("extract", "scan")
    g.add_edge("scan", "validate")
    g.add_conditional_edges("validate", route_after_validate, {"deep_scan": "deep_scan", "enrich": "enrich"})
    g.add_edge("deep_scan", "enrich")
    g.add_edge("enrich", "report")
    g.add_edge("report", END)
    g.add_edge("abort", END)
    return g

def run_pipeline(config):
    global _runner, _loop
    state = {
        "target_url": config["target_url"], "username": config["username"], "password": config["password"],
        "auth_success": False, "auth_method": None, "cookies": {}, "auth_token": None, "auth_error": None,
        "discovered_urls": [], "crawl_error": None, "candidate_endpoints": [],
        "sqlmap_results": [], "scan_error": None, "findings": [], "report_path": None,
        "current_step": "auth", "errors": [], "should_abort": False,
        "_crawl_depth": config.get("crawl_depth", 3), "_max_pages": config.get("max_pages", 100),
        "_sqlmap_timeout": config.get("sqlmap_timeout", 120),
        "_risk": config.get("risk", 2), "_level": config.get("level", 3),
    }
    app = build_graph().compile()
    try:
        return app.invoke(state)
    finally:
        if _runner:
            try: _run_async(_runner.close())
            except: pass
            _runner = None
        if _loop and not _loop.is_closed():
            try: _loop.close()
            except: pass
            _loop = None
