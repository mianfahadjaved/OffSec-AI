import sys
from vulnerability_scanner import VulnerabilityScanner
from report import generate_report
import llm_enriched
import history_utils

if __name__ == "__main__":
    url = sys.argv[1]
    username = sys.argv[2] if len(sys.argv) > 2 else ""
    password = sys.argv[3] if len(sys.argv) > 3 else ""
    scanner = VulnerabilityScanner()
    result = scanner.scan_website(url, username, password)
    findings = result.get('vulnerabilities', [])
    enriched = llm_enriched.llm_enrich_findings(findings)
    generate_report(url, enriched)
    history_utils.save_scan_history(url, enriched)