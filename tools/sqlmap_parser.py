import re, logging
logger = logging.getLogger(__name__)

def parse_sqlmap_output(stdout):
    findings = []
    current_param = None
    lines = stdout.split("\n")
    for idx, line in enumerate(lines):
        pm = re.match(r"\s*Parameter:\s+[#']?(\w+)[#']?\s+\((\w+)\)", line)
        if pm:
            current_param = pm.group(1)
            continue
        tm = re.match(r"\s+Type:\s+(.+)", line)
        if tm and current_param:
            payload = ""
            for la in lines[idx+1:idx+5]:
                plm = re.match(r"\s+Payload:\s+(.+)", la)
                if plm: payload = plm.group(1).strip(); break
            findings.append({"parameter": current_param, "injection_type": tm.group(1).strip(), "payload": payload})
    if not findings:
        for kw in ["boolean-based blind", "time-based blind", "UNION query", "error-based", "stacked queries"]:
            if kw in stdout:
                param = "unknown"
                pm = re.search(r"Parameter:\s+(\w+)", stdout)
                if pm: param = pm.group(1)
                findings.append({"parameter": param, "injection_type": kw, "payload": ""})
    dbms = ""
    dm = re.search(r"back-end DBMS:\s+(.+?)(?:\n|$)", stdout)
    if dm: dbms = dm.group(1).strip()
    for f in findings: f["dbms"] = dbms
    seen, unique = set(), []
    for f in findings:
        k = f"{f['parameter']}:{f['injection_type']}"
        if k not in seen: seen.add(k); unique.append(f)
    logger.info(f"[PARSER] Extracted {len(unique)} findings")
    return unique
