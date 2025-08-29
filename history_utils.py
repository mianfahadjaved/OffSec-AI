import json
import os
from datetime import datetime

def save_scan_history(url, findings):
    history_file = "datasets/scan_history.json"
    entry = {
        "url": url,
        "timestamp": datetime.now().isoformat(),
        "findings": findings
    }
    if os.path.exists(history_file):
        with open(history_file, "r") as f:
            history = json.load(f)
    else:
        history = []
    history.append(entry)
    with open(history_file, "w") as f:
        json.dump(history, f, indent=2)

def get_successful_payloads(vuln=None):
    """
    If vuln is provided, return the best matching payload(s) for that vulnerability type/details.
    Otherwise, return all unique payloads.
    """
    def normalize(text):
        return (text or '').strip().lower()

    if not os.path.exists("datasets/scan_history.json"):
        return []
    with open("datasets/scan_history.json") as f:
        history = json.load(f)
    payloads = []
    for entry in history:
        for finding in entry.get("findings", []):
            payload = finding.get("payload")
            if not payload:
                continue
            # If vuln is provided, filter by normalized type and details
            if vuln:
                if normalize(finding.get("type")) == normalize(vuln.get("type")):
                    # Match on normalized details or matched_content if available
                    finding_details = normalize(finding.get("details")) or normalize(finding.get("matched_content"))
                    vuln_details = normalize(vuln.get("details")) or normalize(vuln.get("matched_content"))
                    if vuln_details and finding_details and vuln_details == finding_details:
                        payloads.append(payload)
                    elif not vuln_details:
                        # If vuln has no details, match only on type
                        payloads.append(payload)
            else:
                payloads.append(payload)
    # Return the first (most recent) matching payload, or all unique payloads if no vuln
    if vuln:
        return payloads[0] if payloads else None
    return list(set(payloads))

def get_cves_from_history(vuln=None):
    """
    If vuln is provided, return the best matching CVEs for that vulnerability type/details.
    Otherwise, return all unique CVEs.
    """
    def normalize(text):
        return (text or '').strip().lower()

    if not os.path.exists("datasets/scan_history.json"):
        return []
    with open("datasets/scan_history.json") as f:
        history = json.load(f)
    cves = []
    for entry in history:
        for finding in entry.get("findings", []):
            cves_list = finding.get("cves")
            if not cves_list:
                continue
            # Normalize cves_list to list if it's a string
            if isinstance(cves_list, str):
                cves_list = [cves_list]
            # If vuln is provided, filter by normalized type and details
            if vuln:
                if normalize(finding.get("type")) == normalize(vuln.get("type")):
                    finding_details = normalize(finding.get("details")) or normalize(finding.get("matched_content"))
                    vuln_details = normalize(vuln.get("details")) or normalize(vuln.get("matched_content"))
                    if vuln_details and finding_details and vuln_details == finding_details:
                        cves.extend(cves_list)
                    elif not vuln_details:
                        cves.extend(cves_list)
            else:
                cves.extend(cves_list)
    # Return the first (most recent) matching CVEs, or all unique CVEs if no vuln
    if vuln:
        return cves if cves else None
    return list(set(cves))
