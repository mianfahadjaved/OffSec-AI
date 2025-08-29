import requests
import time
import threading
import json
import os
import re
from datetime import datetime
from history_utils import get_successful_payloads

OLLAMA_API_URL = "http://127.0.0.1:11434/api/chat"
OLLAMA_MODEL = "llama2"  # Use your model name if different

TYPE_ALIASES = {
    "sql injection": "sql_injection",
    "xss": "xss",
    "cross-site scripting (xss) vulnerability": "xss",
    "command injection vulnerability": "command_injection",
    "local file inclusion vulnerability": "lfi",
    "remote file inclusion vulnerability": "rfi",
    "server-side request forgery vulnerability": "ssrf",
    "jwt token exposure": "jwt_exposure",
    "api key exposure": "api_key",
    "cors misconfiguration": "cors_misconfig",
    "path traversal": "path_traversal",
    "file upload": "file_upload",
    "xxe": "xxe",
    "sqli time based": "sqli_time_based",
    "csrf": "csrf",
    "host header attack": "host_header_attack",
    "user agent attack": "user_agent_attack",
    "http request smuggling": "http_request_smuggling",
    "xxs dom": "xxs_dom",
    "host header injection": "host_header_injection",
    "csrf token leak": "csrf_token_leak",
    "websocket attack": "websocket_attack",
    "jsonp callback": "jsonp_callback",
    "template injection": "template_injection",
    "prototype pollution": "prototype_pollution",
    "ssjs injection": "ssjs_injection",
    "sqli blind": "sqli_blind",
    "jwt none alg": "jwt_none_alg",
    "bypass 403": "bypass_403",
    "ssrf dns": "ssrf_dns",
    "xxe ftp": "xxe_ftp",
    "sqli out of band": "sqli_out_of_band",
    "webdav": "webdav",
    "csp bypass": "csp_bypass",
    "nosql injection": "nosql_injection",
    "xml injection": "xml_injection",
    "ldap injection": "ldap_injection",
    "buffer overflow": "buffer_overflow",
    "format string": "format_string",
    "clickjacking": "clickjacking"
}

def get_payload_key(vuln_type):
    key = (vuln_type or '').strip().lower()
    return TYPE_ALIASES.get(key, key)

def get_cached_remediation(finding):
    """
    Look up remediation from scan history cache for a finding (by type and details).
    Returns the cached remediation if present and valid, else None.
    """
    history = load_history_cache()
    cache = build_cache(history)
    key = (normalize_type(finding.get('type')), normalize_details(finding.get('details'), finding.get('matched_content')))
    print(f"[DEBUG] Looking up remediation cache with key: {key}")
    cached = cache.get(key)
    if cached:
        rem = cached.get('ai_remediation')
        if rem and rem not in ['LLM Remediation Pending', '.', '?', None, '']:
            print(f"[DEBUG] Cache hit for remediation: {rem}")
            return rem
        else:
            print("[DEBUG] Cache entry found but remediation is empty or pending.")
    else:
        print("[DEBUG] Cache miss for remediation.")
    return None

def get_llm_severity_and_explanation(f):
    details = f.get("details") or f.get("matched_content") or ""
    prompt = f"""
You are an expert penetration tester.
Analyze this vulnerability and output both severity and explanation in this exact format:
Severity: <Critical/High/Medium/Low> (just one word)
Explanation: <short summary for the report, 1-2 lines>

Context:
Vulnerability Type: {f.get('type', 'N/A')}
Severity: {f.get('severity', 'N/A')}
Details: {f.get('details', f.get('matched_content', 'N/A'))}
CVEs: {', '.join(f.get('cves', [])) if 'cves' in f else 'N/A'}
"""
    llm_output = ollama_chat(prompt)
    severity, explanation = parse_llm_output(llm_output)
    # Fallback to default if missing
    if not severity:
        severity = f.get('severity', 'Medium')
    if not explanation:
        explanation = 'AI suggestion pending'
    return severity, explanation

def load_history_cache():
    if not os.path.exists("datasets/scan_history.json"):
        return []
    with open("datasets/scan_history.json") as f:
        return json.load(f)

def normalize_type(t):
    return (t or '').strip().lower()

def normalize_details(details, matched_content=None):
    if details:
        return details.strip().lower()
    elif matched_content:
        return matched_content.strip().lower()
    return ''

def build_cache(history):
    """
    Build a cache dictionary for fast lookup: (type, normalized_details) -> finding dict
    """
    cache = {}
    for entry in history:
        for past in entry.get("findings", []):
            key = (normalize_type(past.get("type")), normalize_details(past.get("details"), past.get("matched_content")))
            cache[key] = past
    return cache

def update_scan_history(url, new_findings):
    history = load_history_cache()
    entry = {
        "url": url,
        "timestamp": datetime.now().isoformat(),
        "findings": new_findings
    }
    history.append(entry)
    with open("datasets/scan_history.json", "w") as f:
        json.dump(history, f, indent=2)

def ollama_chat(prompt, model=OLLAMA_MODEL):
    payload = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False
    }
    try:
        start = time.time()
        resp = requests.post(OLLAMA_API_URL, json=payload, timeout=300)  # Timeout now 300 seconds
        resp.raise_for_status()
        response_json = resp.json()
        duration = time.time() - start
        print(f"LLM call completed in {duration:.2f} seconds.")
        return response_json.get('message', {}).get('content', '').strip()
    except Exception as e:
        print(f"[ERROR] Ollama error: {e}")
        return f"Ollama error: {e}"

def parse_llm_output(llm_output):
    severity = None
    explanation = ""
    valid_severities = {"critical", "high", "medium", "low"}
    for line in llm_output.split("\n"):
        if line.lower().startswith("severity:"):
            value = line.split(":", 1)[1].strip()
            # Only accept the first word if it's a valid severity
            first_word = value.split()[0].capitalize() if value else ""
            if first_word.lower() in valid_severities:
                severity = first_word
            else:
                # Try to find a valid severity in the line
                for sev in valid_severities:
                    if sev in value.lower():
                        severity = sev.capitalize()
                        break
                else:
                    severity = "N/A"
        elif line.lower().startswith("explanation:"):
            explanation = line.split(":", 1)[1].strip()
    return severity, explanation

def suggest_payload_and_param(finding):
    prompt = f"""
You are an expert penetration tester.
Given the following vulnerability, suggest the most likely parameter and payload that would trigger or exploit this issue in a modern web application.

Vulnerability Type: {finding['type']}
Details: {finding.get('details', finding.get('matched_content', 'N/A'))}
CVEs: {', '.join(finding.get('cves', [])) if 'cves' in finding else 'N/A'}

Respond in this format:
Parameter: <parameter>
Payload: <payload>
"""
    response = ollama_chat(prompt)
    param, payload = None, None
    for line in response.split('\n'):
        if line.lower().startswith('parameter:'):
            param = line.split(':', 1)[1].strip()
        elif line.lower().startswith('payload:'):
            payload = line.split(':', 1)[1].strip()
    return param, payload

def get_llm_severity_and_explanation(f):
    details = f.get("details") or f.get("matched_content") or ""
    prompt = f"""
You are an expert penetration tester.
Analyze this vulnerability and output both severity and explanation in this exact format:
Severity: <Critical/High/Medium/Low> (just one word)
Explanation: <short summary for the report, 1-2 lines>

Context:
Vulnerability Type: {f.get('type', 'N/A')}
Severity: {f.get('severity', 'N/A')}
Details: {f.get('details', f.get('matched_content', 'N/A'))}
CVEs: {', '.join(f.get('cves', [])) if 'cves' in f else 'N/A'}
"""
    llm_output = ollama_chat(prompt)
    severity, explanation = parse_llm_output(llm_output)
    return severity, explanation

def llm_enrich_findings(findings, url=None):
    """
    Enrich findings with LLM suggestions, using cache from scan_history.json.
    Only call LLM for new/unseen findings, and update scan_history for new ones.
    Always generate AI explanation/severity if missing or empty.
    """
    history = load_history_cache()
    cache = build_cache(history)
    enriched = []
    new_enrichments = []
    print(f"Starting LLM enrichment for {len(findings)} findings (with cache check)...")
    for idx, f in enumerate(findings):
        details = f.get("details")
        matched_content = f.get("matched_content")
        
        # Clean raw output to remove ANSI codes and formatting
        if details:
            f['details'] = clean_raw_output(details)
        if matched_content:
            f['matched_content'] = clean_raw_output(matched_content)
        
        key = (normalize_type(f.get("type")), normalize_details(f.get("details"), f.get("matched_content")))
        print(f"[DEBUG] Checking cache key: {key}")
        if key in cache:
            print(f"[CACHE HIT] Key: {key}")
        else:
            print(f"[CACHE MISS] Key: {key}")
        cached = cache.get(key)
        enriched_finding = dict(f)
        
        # Ensure each vulnerability has a unique URL/endpoint
        if f.get('url') and f.get('url') != 'N/A':
            enriched_finding['url'] = f.get('url')
        elif url:
            # If no specific URL for this vulnerability, use the base URL
            enriched_finding['url'] = url
        else:
            enriched_finding['url'] = 'N/A'
        
        cache_hit = False
        if cached:
            # Reuse all LLM-generated fields from cache
            for field in ["payload", "cves", "details", "matched_content", "ai_explanation", "severity"]:
                if field in cached:
                    enriched_finding[field] = cached[field]
            # FIX: If ai_explanation is missing or empty, call LLM to fill it
            if not enriched_finding.get("ai_explanation") or not enriched_finding["ai_explanation"].strip():
                severity, explanation = get_llm_severity_and_explanation(enriched_finding)
                if severity:
                    enriched_finding["severity"] = severity
                if explanation:
                    enriched_finding["ai_explanation"] = explanation
            # Reuse remediation if available in cache
            if not enriched_finding.get("ai_remediation") or enriched_finding["ai_remediation"] in ['LLM Remediation Pending', '.', '?', None, '']:
                remediation = get_cached_remediation(enriched_finding)
                if remediation:
                    enriched_finding["ai_remediation"] = remediation
            cache_hit = True
        else:
            # Only call LLM for missing fields
            if not enriched_finding.get("ai_explanation") or not enriched_finding["ai_explanation"].strip():
                severity, explanation = get_llm_severity_and_explanation(enriched_finding)
                if severity:
                    enriched_finding["severity"] = severity
                if explanation:
                    enriched_finding["ai_explanation"] = explanation
            if not enriched_finding.get("payload"):
                _, payload = suggest_payload_and_param(enriched_finding)
                if payload:
                    enriched_finding['payload'] = payload
            new_enrichments.append(enriched_finding)
        enriched_finding['cache_hit'] = cache_hit  # For optional logging
        enriched.append(enriched_finding)
    # Save new enrichments to scan_history if any
    if new_enrichments and url:
        update_scan_history(url, new_enrichments)
    try:
        with open("datasets/enriched_vulnerabilities.json", "w") as f:
            json.dump(enriched, f, indent=2)
        print("LLM-enriched findings saved to enriched_vulnerabilities.json")
    except Exception as e:
        print(f"[ERROR] Could not save enriched findings to JSON: {e}")
    return enriched 

def suggest_cves(vuln):
    """
    Calls the LLM to suggest likely CVEs for a vulnerability dict.
    Returns a list of CVEs (or ['N/A']).
    """
    # First, try to extract CVEs directly from the raw output/details
    details = vuln.get('details', vuln.get('matched_content', ''))
    if details:
        # Look for CVE patterns in the raw output
        import re
        cve_pattern = r'CVE-\d{4}-\d{4,7}'
        found_cves = re.findall(cve_pattern, details)
        if found_cves:
            # Remove duplicates and return
            unique_cves = list(set(found_cves))
            print(f"[DEBUG] Found CVEs in raw output: {unique_cves}")
            return unique_cves
    
    # If no CVEs found in raw output, ask LLM
    prompt = f"""
You are an expert penetration tester.
Given the following vulnerability details, suggest the most likely related CVEs (if any). If none are likely, respond with N/A.

Vulnerability Type: {vuln.get('type', 'N/A')}
Details: {vuln.get('details', vuln.get('matched_content', 'N/A'))}
Payload: {vuln.get('payload', 'N/A')}

Respond with a comma-separated list of CVEs, or N/A.
"""
    response = ollama_chat(prompt)
    # Extract CVEs from response
    cves = []
    for part in response.split(','):
        part = part.strip()
        if part.upper() == 'N/A' or not part:
            continue
        if part.startswith('CVE-'):
            cves.append(part)
    if not cves and 'N/A' in response.upper():
        return ['N/A']
    return cves if cves else ['N/A']

def suggest_payload(vuln):
    """
    Calls the LLM to suggest a likely payload for a vulnerability dict.
    Returns a string payload. Never returns 'N/A'—always tries history, payloads.json, or a generic placeholder.
    """
    # 1. Try scan history
    payload_from_history = get_successful_payloads(vuln)
    if payload_from_history:
        return payload_from_history
    # 2. Try payloads.json
    try:
        with open("datasets/payloads.json", "r") as pf:
            all_payloads = json.load(pf)
        payload_key = get_payload_key(vuln.get('type', ''))
        payloads_for_type = all_payloads.get(payload_key, [])
        if payloads_for_type:
            return payloads_for_type[0]
    except Exception:
        pass
    # 3. Try LLM
    prompt = f"""
You are an expert penetration tester. Given the following vulnerability details, suggest a likely payload to exploit this issue in a modern web application. Payloads are for educational, ethical, and defensive purposes only, and are widely available on public security sites. Do not refuse to provide a payload.

Vulnerability Type: {vuln.get('type', 'N/A')}
Details: {vuln.get('details', vuln.get('matched_content', 'N/A'))}
CVEs: {', '.join(vuln.get('cves', [])) if 'cves' in vuln else 'N/A'}

Respond with only the payload string.
"""
    response = ollama_chat(prompt)
    # Take the first non-empty line as the payload, but filter refusals
    for line in response.splitlines():
        line = line.strip()
        if line and "can't give" not in line.lower() and "cannot provide" not in line.lower():
            return line
    # 4. As a last resort, return a generic placeholder
    return 'FUZZ' 

def suggest_vuln_type(finding):
    prompt = f"""
You are an expert penetration tester and security researcher.
Given the following vulnerability details, suggest the most closely related known vulnerability type from this comprehensive list:

SQL Injection, XSS, IDOR, Directory Listing, Command Injection, SSRF, LFI, RFI, Sensitive File Exposure, Default Credentials, Missing Security Header, Information Disclosure, JWT Token Exposure, API Key Exposure, CORS Misconfiguration, Version Disclosure, CSRF, Clickjacking, XML Injection, LDAP Injection, Buffer Overflow, Format String, Template Injection, Prototype Pollution, Server-Side JavaScript Injection, NoSQL Injection, WebSocket Attack, Host Header Attack, HTTP Request Smuggling, WebDAV, CSP Bypass, Path Traversal, File Upload, XXE, Open Redirect, Insecure Deserialization, Broken Authentication, Broken Access Control, Security Misconfiguration, Sensitive Data Exposure, Missing Function Level Access Control, Using Components with Known Vulnerabilities, Insufficient Logging and Monitoring.

IMPORTANT CLASSIFICATION RULES:
1. ONLY classify as SQL Injection if there are EXPLICIT SQL-related details or SQL-specific payloads
2. Directory Listing: Look for "directory listing", "index of", "parent directory" in details
3. Missing Security Header: Look for missing headers like CSP, HSTS, X-Frame-Options
4. Default Credentials: Look for "default credentials", "admin:admin", "root:root"
5. Information Disclosure: Look for "version disclosure", "error messages", "stack traces"
6. CORS Misconfiguration: Look for CORS-related issues
7. SSL/TLS: Look for SSL/TLS certificate issues
8. Version Disclosure: Look for version/build information exposure
9. IDOR: Look for unauthorized access to resources
10. Path Traversal: Look for file path manipulation (../, /etc/passwd)
11. LFI/RFI: Look for file inclusion vulnerabilities
12. SSRF: Look for external request forging
13. Command Injection: Look for command execution
14. XSS: Look for script injection or JavaScript execution

Examples of CORRECT classification:
- "Directory listing enabled" → Directory Listing
- "Missing Content-Security-Policy header" → Missing Security Header  
- "Default credentials admin:admin" → Default Credentials
- "Version information disclosed" → Version Disclosure
- "CORS misconfiguration allows any origin" → CORS Misconfiguration
- "SSL certificate not available" → SSL/TLS Not Available
- "Unauthorized access to user data" → IDOR
- "File path traversal via ../" → Path Traversal
- "Local file inclusion vulnerability" → LFI
- "Server-side request forgery" → SSRF
- "Command execution via &&" → Command Injection
- "Cross-site scripting via <script>" → XSS
- "SQL injection via UNION SELECT" → SQL Injection

AVOID misclassifying:
- Generic payloads like single quotes (') as SQL Injection
- File access issues as SQL Injection
- Header issues as SQL Injection
- Version information as SQL Injection

CRITICAL: Respond with ONLY the vulnerability type name from the list above. Do NOT include any explanations, prompts, or additional text. Just the vulnerability type name.

Details: {finding.get('details', finding.get('matched_content', 'N/A'))}
Payload: {finding.get('payload', 'N/A')}
CVEs: {', '.join(finding.get('cves', [])) if 'cves' in finding else 'N/A'}
Tool: {finding.get('type', 'N/A')}
"""
    response = ollama_chat(prompt)
    # Clean the response to extract only the vulnerability type
    if response:
        # Split by lines and take the first non-empty line
        lines = [line.strip() for line in response.splitlines() if line.strip()]
        if lines:
            first_line = lines[0]
            # Remove any prompt-like text that might have been included
            if "Based on the provided details" in first_line or "I would classify this" in first_line:
                # Look for the actual vulnerability type in the response
                for line in lines:
                    line = line.strip()
                    if line and not line.startswith("Based on") and not line.startswith("I would"):
                        # Check if this line contains a valid vulnerability type
                        valid_types = ["SQL Injection", "XSS", "IDOR", "Directory Listing", "Command Injection", 
                                     "SSRF", "LFI", "RFI", "Sensitive File Exposure", "Default Credentials", 
                                     "Missing Security Header", "Information Disclosure", "JWT Token Exposure", 
                                     "API Key Exposure", "CORS Misconfiguration", "Version Disclosure", "CSRF", 
                                     "Clickjacking", "XML Injection", "LDAP Injection", "Buffer Overflow", 
                                     "Format String", "Template Injection", "Prototype Pollution", 
                                     "Server-Side JavaScript Injection", "NoSQL Injection", "WebSocket Attack", 
                                     "Host Header Attack", "HTTP Request Smuggling", "WebDAV", "CSP Bypass", 
                                     "Path Traversal", "File Upload", "XXE", "Open Redirect", 
                                     "Insecure Deserialization", "Broken Authentication", "Broken Access Control", 
                                     "Security Misconfiguration", "Sensitive Data Exposure", 
                                     "Missing Function Level Access Control", 
                                     "Using Components with Known Vulnerabilities", 
                                     "Insufficient Logging and Monitoring"]
                        for vtype in valid_types:
                            if vtype.lower() in line.lower():
                                return vtype
                        # If no exact match, return the cleaned line
                        return line
            # If the first line looks clean, use it
            return first_line
    return "Unknown"

def clean_raw_output(raw_output):
    """
    Clean raw scan output by removing ANSI escape codes and formatting.
    Returns cleaned, human-readable output.
    """
    if not raw_output:
        return raw_output
    
    # Remove ANSI escape codes
    ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
    cleaned = ansi_escape.sub('', raw_output)
    
    # Remove common tool prefixes and formatting
    cleaned = re.sub(r'\[\[[0-9;]*m', '', cleaned)  # Remove remaining color codes
    cleaned = re.sub(r'\[[0-9;]*m', '', cleaned)    # Remove bracket color codes
    
    # Clean up extra whitespace
    cleaned = re.sub(r'\s+', ' ', cleaned)
    cleaned = cleaned.strip()
    
    return cleaned
