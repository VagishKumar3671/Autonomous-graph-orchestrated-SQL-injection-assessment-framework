from typing import TypedDict, Optional


class PipelineState(TypedDict):
    target_url: str
    username: str
    password: str
    auth_success: bool
    auth_method: Optional[str]
    cookies: dict
    auth_token: Optional[str]
    auth_error: Optional[str]
    discovered_urls: list[dict]
    crawl_error: Optional[str]
    candidate_endpoints: list[dict]
    sqlmap_results: list[dict]
    scan_error: Optional[str]
    findings: list[dict]
    report_path: Optional[str]
    current_step: str
    errors: list[str]
    should_abort: bool
    _crawl_depth: int
    _max_pages: int
    _sqlmap_timeout: int
    _risk: int
    _level: int
