import click
import sys
import time
from tools.checker import print_tool_status


@click.group()
def cli():
    """Astra SQLi Agent - AI-Orchestrated SQL Injection Detection"""
    pass


@cli.command()
@click.option("--url", required=True, help="Target URL")
@click.option("--username", required=True, help="Login username/email")
@click.option("--password", required=True, help="Login password")
@click.option("--depth", default=3, help="Crawl depth (default: 3)")
@click.option("--max-pages", default=100, help="Max pages to crawl (default: 100)")
@click.option("--sqlmap-timeout", default=120, help="sqlmap timeout per endpoint in seconds (default: 120)")
@click.option("--risk", default=2, type=click.IntRange(1, 3), help="sqlmap risk level 1-3 (default: 2)")
@click.option("--level", default=3, type=click.IntRange(1, 5), help="sqlmap test level 1-5 (default: 3)")
def scan(url, username, password, depth, max_pages, sqlmap_timeout, risk, level):
    """Run SQL injection scan against a target."""
    click.echo("=" * 60)
    click.echo("  Astra SQLi Agent")
    click.echo("=" * 60)
    click.echo(f"  Target:     {url}")
    click.echo(f"  Username:   {username}")
    click.echo(f"  Depth:      {depth}")
    click.echo(f"  Max pages:  {max_pages}")
    click.echo(f"  Timeout:    {sqlmap_timeout}s per endpoint")
    click.echo(f"  Risk:       {risk}")
    click.echo(f"  Level:      {level}")
    click.echo("-" * 60)

    tool_output, tools = print_tool_status()
    click.echo(tool_output)
    if not tools.get("sqlmap"):
        click.echo("\n[!] sqlmap is required. Install it before scanning.")
        sys.exit(1)

    click.echo("=" * 60)
    click.echo()

    start = time.time()

    from graph.workflow import run_pipeline
    config = {"target_url": url.rstrip("/"), "username": username, "password": password,
              "crawl_depth": depth, "max_pages": max_pages, "sqlmap_timeout": sqlmap_timeout,
              "risk": risk, "level": level}

    try:
        result = run_pipeline(config)
    except KeyboardInterrupt:
        click.echo("\n[!] Interrupted.")
        sys.exit(1)
    except Exception as e:
        click.echo(f"\n[ERROR] {e}")
        sys.exit(1)

    elapsed = time.time() - start
    click.echo()
    click.echo("=" * 60)

    if result.get("should_abort"):
        click.echo(f"  ABORTED: {result.get('auth_error')}")
        sys.exit(1)

    findings = result.get("findings", [])
    confirmed = [f for f in findings if f["status"] == "CONFIRMED"]
    likely = [f for f in findings if f["status"] == "LIKELY"]
    possible = [f for f in findings if f["status"] == "POSSIBLE"]

    click.echo(f"  Done in {elapsed:.0f}s")
    click.echo(f"  Findings: {len(confirmed)} confirmed, {len(likely)} likely, {len(possible)} possible")
    if result.get("report_path"):
        click.echo(f"  Report: {result['report_path']}")
    click.echo("=" * 60)


if __name__ == "__main__":
    cli()
