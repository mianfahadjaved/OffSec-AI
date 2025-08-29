#!/usr/bin/env python3
# MUST BE AT VERY TOP (before any other imports)
import os
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '3'  # Suppress ALL TensorFlow logs
os.environ['TF_ENABLE_ONEDNN_OPTS'] = '0'

# Configure TensorFlow before any other imports
def configure_tensorflow():
    import tensorflow as tf
    tf.get_logger().setLevel('ERROR')  # Additional suppression
    import logging
    tf_logger = logging.getLogger('tensorflow')
    tf_logger.setLevel(logging.ERROR)
    tf.config.run_functions_eagerly(True)  #

configure_tensorflow()

# Now your regular imports
import subprocess
from vulnerability_scanner import VulnerabilityScanner
from report import generate_report
from rich.console import Console
import json
import llm_enriched
import argparse
import history_utils
import re
from recon.recon import run_recon
from basic_report import generate_report as generate_basic_report
from advanced_report import generate_advanced_report
from vulnerability_scanner_extensions import scan_with_extensions
from history_utils import get_successful_payloads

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

TYPE_ALIASES = {
    "sql injection": "sql_injection",
    "xss": "xss",
    "cross-site scripting (xss) vulnerability": "xss",
    "cross-site scripting": "xss",
    "command injection vulnerability": "command_injection",
    "command injection": "command_injection",
    "local file inclusion vulnerability": "lfi",
    "local file inclusion": "lfi",
    "remote file inclusion vulnerability": "rfi",
    "remote file inclusion": "rfi",
    "server-side request forgery vulnerability": "ssrf",
    "server-side request forgery": "ssrf",
    "ssrf": "ssrf",
    "jwt token exposure": "jwt_exposure",
    "jwt exposure": "jwt_exposure",
    "api key exposure": "api_key",
    "api key": "api_key",
    "cors misconfiguration": "cors_misconfig",
    "cors": "cors_misconfig",
    "path traversal": "path_traversal",
    "file upload": "file_upload",
    "xxe": "xxe",
    "xml external entity": "xxe",
    "sqli time based": "sqli_time_based",
    "sql injection time based": "sqli_time_based",
    "csrf": "csrf",
    "cross-site request forgery": "csrf",
    "host header attack": "host_header_attack",
    "host header injection": "host_header_injection",
    "user agent attack": "user_agent_attack",
    "http request smuggling": "http_request_smuggling",
    "xxs dom": "xxs_dom",
    "dom xss": "xxs_dom",
    "csrf token leak": "csrf_token_leak",
    "websocket attack": "websocket_attack",
    "jsonp callback": "jsonp_callback",
    "template injection": "template_injection",
    "prototype pollution": "prototype_pollution",
    "ssjs injection": "ssjs_injection",
    "server-side javascript injection": "ssjs_injection",
    "sqli blind": "sqli_blind",
    "sql injection blind": "sqli_blind",
    "jwt none alg": "jwt_none_alg",
    "bypass 403": "bypass_403",
    "ssrf dns": "ssrf_dns",
    "xxe ftp": "xxe_ftp",
    "sqli out of band": "sqli_out_of_band",
    "sql injection out of band": "sqli_out_of_band",
    "webdav": "webdav",
    "csp bypass": "csp_bypass",
    "content security policy bypass": "csp_bypass",
    "nosql injection": "nosql_injection",
    "xml injection": "xml_injection",
    "ldap injection": "ldap_injection",
    "buffer overflow": "buffer_overflow",
    "format string": "format_string",
    "clickjacking": "clickjacking",
    "idor": "idor",
    "insecure direct object reference": "idor",
    "directory listing": "directory_listing",
    "sensitive file exposure": "sensitive_file_exposure",
    "default credentials": "default_credentials",
    "missing security header": "missing_security_header",
    "information disclosure": "information_disclosure",
    "version disclosure": "version_disclosure",
    "ssl/tls not available": "ssl_tls_not_available",
    "ssl tls": "ssl_tls_not_available",
    "open redirect": "open_redirect",
    "server-side template injection": "template_injection",
    "client-side template injection": "template_injection",
    "insecure deserialization": "insecure_deserialization",
    "broken authentication": "broken_authentication",
    "broken access control": "broken_access_control",
    "security misconfiguration": "security_misconfiguration",
    "sensitive data exposure": "sensitive_data_exposure",
    "missing function level access control": "missing_function_level_access_control",
    "using components with known vulnerabilities": "using_components_with_known_vulnerabilities",
    "insufficient logging and monitoring": "insufficient_logging_and_monitoring"
}

def get_payload_key(vuln_type):
    key = (vuln_type or '').strip().lower()
    return TYPE_ALIASES.get(key, key)

def infer_vulnerability_type(vuln):
    """
    Infer vulnerability type from details, payload, and other information when LLM classification fails.
    Returns a normalized vulnerability type or None if cannot be inferred.
    """
    details = ((vuln.get('details') or '') + ' ' + (vuln.get('matched_content') or '')).lower()
    payload = str(vuln.get('payload', '')).lower()
    tool_type = str(vuln.get('type', '')).lower()
    
    # Check for very specific patterns first (highest priority)
    
    # Directory listing - very specific pattern
    if any(pattern in details for pattern in ['directory listing', 'index of', 'listing', 'parent directory']):
        return "directory_listing"
    
    # Missing Security Headers - very specific pattern
    if any(pattern in details for pattern in ['missing security header', 'security header', 'csp', 'hsts', 'x-frame-options', 'x-content-type-options']):
        return "missing_security_header"
    
    # Default credentials - very specific pattern
    if any(pattern in details for pattern in ['default credentials', 'default password', 'admin:admin', 'root:root']):
        return "default_credentials"
    
    # Sensitive file exposure - very specific pattern
    if any(pattern in details for pattern in ['sensitive file', 'backup file', '.bak file', '.old file', 'configuration file']):
        return "sensitive_file_exposure"
    
    # Information Disclosure - very specific pattern
    if any(pattern in details for pattern in ['version disclosure', 'error message', 'stack trace', 'debug information', 'information disclosure']):
        return "information_disclosure"
    
    # CORS Misconfiguration - very specific pattern
    if any(pattern in details for pattern in ['cors', 'cross-origin', 'access-control-allow-origin']):
        return "cors_misconfiguration"
    
    # SSL/TLS issues - very specific pattern
    if any(pattern in details for pattern in ['ssl', 'tls', 'certificate', 'https not available']):
        return "ssl_tls_not_available"
    
    # Version Disclosure - very specific pattern
    if any(pattern in details for pattern in ['version', 'build', 'release']):
        return "version_disclosure"
    
    # CSRF - very specific pattern
    if any(pattern in details for pattern in ['csrf', 'cross-site request forgery', 'missing csrf token']):
        return "csrf"
    
    # IDOR - very specific pattern
    if any(pattern in details for pattern in ['idor', 'insecure direct object reference', 'unauthorized access', 'access control']):
        return "idor"
    
    # Path Traversal - very specific pattern
    if any(pattern in details for pattern in ['path traversal', 'directory traversal', 'file traversal']) or \
       any(pattern in payload for pattern in ['../', '..\\', '/etc/passwd', 'c:\\windows', '..%2f', '..%5c']):
        return "path_traversal"
    
    # LFI/RFI - very specific pattern
    if any(pattern in details for pattern in ['file inclusion', 'local file inclusion', 'remote file inclusion']) or \
       any(pattern in payload for pattern in ['php://', 'file://', 'http://', 'ftp://', 'data://']):
        if 'http://' in payload or 'ftp://' in payload or 'data://' in payload:
            return "rfi"
        else:
            return "lfi"
    
    # SSRF - very specific pattern
    if any(pattern in details for pattern in ['ssrf', 'server-side request forgery', 'external request']) or \
       any(pattern in payload for pattern in ['http://', 'https://', 'ftp://', 'gopher://', 'dict://']):
        return "ssrf"
    
    # Command Injection - very specific pattern
    if any(pattern in details for pattern in ['command injection', 'command execution', 'shell command']) or \
       any(pattern in payload for pattern in ['&&', '||', ';', '|', '`', '$(', 'whoami', 'ls', 'cat', 'id']):
        return "command_injection"
    
    # XSS - very specific pattern
    if any(pattern in details for pattern in ['xss', 'cross-site scripting', 'script injection']) or \
       any(pattern in payload for pattern in ['<script>', 'javascript:', 'onload', 'onerror', 'onclick', 'alert(']):
        return "xss"
    
    # SQL Injection - check for very specific SQL patterns only
    if any(pattern in details for pattern in ['sql injection', 'sql query', 'database error', 'mysql error', 'postgresql error']) or \
       any(pattern in payload for pattern in ["' or '1'='1", "union select", "drop table", "insert into", "update set", "delete from", "select * from"]):
        return "sql_injection"
    
    # If tool type contains specific information, try to extract
    if 'nuclei' in tool_type:
        if 'sql' in tool_type or 'sqli' in tool_type:
            return "sql_injection"
        elif 'xss' in tool_type:
            return "xss"
        elif 'lfi' in tool_type:
            return "lfi"
        elif 'rfi' in tool_type:
            return "rfi"
        elif 'ssrf' in tool_type:
            return "ssrf"
        elif 'csrf' in tool_type:
            return "csrf"
        elif 'idor' in tool_type:
            return "idor"
        elif 'directory-listing' in tool_type:
            return "directory_listing"
        elif 'missing-header' in tool_type:
            return "missing_security_header"
        elif 'default-credential' in tool_type:
            return "default_credentials"
        elif 'information-disclosure' in tool_type:
            return "information_disclosure"
    
    # If still can't determine, return None to use default fallback
    return None

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--url', type=str, help='Target URL')
    parser.add_argument('--username', type=str, default='', help='Username')
    parser.add_argument('--password', type=str, default='', help='Password')
    parser.add_argument('--noinput', action='store_true', help='Run non-interactively')
    parser.add_argument('--scan_mode', type=str, choices=['basic', 'intermediate', 'advanced'], help='Scan mode: basic, intermediate, or advanced')
    args = parser.parse_args()

    console = Console()
    console.print("\nWelcome to the Advanced Vulnerability Scanner")
    console.print("Please note: Use this tool responsibly and only on authorized targets\n")

    scan_mode = args.scan_mode
    if not scan_mode:
        while True:
            console.print("Select scan mode:")
            console.print("1. Basic scan (quick, includes attacks, no LLM enrichment)")
            console.print("2. Intermediate scan (includes LLM enrichment, more advanced)")
            console.print("3. Advanced scan (LLM enrichment + optional AI remediation suggestions)")
            mode_input = input("Enter 1 for Basic, 2 for Intermediate, 3 for Advanced (or 'quit' to exit): ").strip()
            if mode_input == '1':
                scan_mode = 'basic'
                break
            elif mode_input == '2':
                scan_mode = 'intermediate'
                break
            elif mode_input == '3':
                scan_mode = 'advanced'
                break
            elif mode_input.lower() == 'quit':
                return
            else:
                console.print("[blue]Invalid input. Please enter 1, 2, 3, or 'quit'.[/blue]")

    if scan_mode == 'basic':
        cmd = ["python", "basic_main.py"]
        if args.url:
            cmd += ["--url", args.url]
        if args.username:
            cmd += ["--username", args.username]
        if args.password:
            cmd += ["--password", args.password]
        if args.noinput:
            cmd.append("--noinput")
        subprocess.run(cmd)
        return  # ✅ FIX: Prevents running intermediate scan below

    if scan_mode == 'advanced':
        cmd = ["python", "advanced_main.py"]
        if args.url:
            cmd += ["--url", args.url]
        if args.username:
            cmd += ["--username", args.username]
        if args.password:
            cmd += ["--password", args.password]
        if args.noinput:
            cmd.append("--noinput")
        subprocess.run(cmd)
        return

    if scan_mode == 'intermediate':
        while True:
            if args.url and args.noinput:
                url = args.url
                username = args.username
                password = args.password
            else:
                url = input("Enter website to scan (or 'quit' to exit): ")
                if url.lower() == 'quit':
                    return
                username = input("Enter username (or press Enter to skip): ")
                password = input("Enter password (or press Enter to skip): ")

            recon_data = run_recon(url)
            console.print("[green]Recon completed. IP and technology stack gathered.[/green]")

            # Use the extension-based scanner
            scan_result = scan_with_extensions(url, username, password)
            vulnerabilities = scan_result.get('vulnerabilities', [])
            console.print(f"[cyan]{len(vulnerabilities)} vulnerabilities found before LLM enrichment.[/cyan]")
            discovered_urls = scan_result.get('discovered_urls', [])

            # Save discovered URLs to a new file
            with open("datasets/discovered_urls.json", "w") as f:
                json.dump(discovered_urls, f, indent=2)

            # Clean raw output and ensure proper URL assignment for each vulnerability
            for vuln in vulnerabilities:
                # Clean raw output to remove ANSI codes
                if vuln.get('details'):
                    vuln['details'] = clean_raw_output(vuln.get('details'))
                if vuln.get('matched_content'):
                    vuln['matched_content'] = clean_raw_output(vuln.get('matched_content'))
                
                # Ensure each vulnerability has a proper URL
                if not vuln.get('url') or vuln.get('url') == 'N/A':
                    # Try to extract specific endpoint from details or use base URL
                    details = (vuln.get('details') or '') + ' ' + (vuln.get('matched_content') or '')
                    if 'http://' in details or 'https://' in details:
                        # Extract URL from details if present
                        import re
                        url_match = re.search(r'https?://[^\s]+', details)
                        if url_match:
                            vuln['url'] = url_match.group(0)
                        else:
                            vuln['url'] = url
                    else:
                        vuln['url'] = url

            # Normalize vulnerabilities for consistent reporting
            KNOWN_TYPES = {
                "SQL Injection", "XSS", "Cross-site Scripting (XSS) vulnerability", "Cross-site Scripting", "Directory Listing", 
                "Command Injection vulnerability", "Command Injection", "Server-Side Request Forgery vulnerability", 
                "Server-Side Request Forgery", "SSRF", "Local File Inclusion vulnerability", "Local File Inclusion", "LFI",
                "Remote File Inclusion vulnerability", "Remote File Inclusion", "RFI", "Sensitive File Exposure", 
                "Default Credentials", "Missing Security Header: Strict-Transport-Security", 
                "Missing Security Header: Content-Security-Policy", "Missing Security Header: X-Frame-Options", 
                "Missing Security Header: X-Content-Type-Options", "Missing Security Header: X-XSS-Protection", 
                "Missing Security Header", "Information Disclosure", "SSL/TLS Not Available", "JWT Token Exposure", 
                "JWT Exposure", "API Key Exposure", "API Key", "CORS Misconfiguration", "CORS", "Version Disclosure",
                "CSRF", "Cross-site Request Forgery", "Clickjacking", "XML Injection", "LDAP Injection", 
                "Buffer Overflow", "Format String", "Template Injection", "Prototype Pollution", 
                "Server-Side JavaScript Injection", "SSJS Injection", "NoSQL Injection", "WebSocket Attack", 
                "Host Header Attack", "Host Header Injection", "HTTP Request Smuggling", "WebDAV", 
                "CSP Bypass", "Content Security Policy Bypass", "IDOR", "Insecure Direct Object Reference",
                "Path Traversal", "File Upload", "XXE", "XML External Entity", "SQL Injection Time Based",
                "SQL Injection Blind", "SQL Injection Out of Band", "JWT None Alg", "Bypass 403", 
                "SSRF DNS", "XXE FTP", "Open Redirect", "Server-Side Template Injection", 
                "Client-Side Template Injection", "Insecure Deserialization", "Broken Authentication", 
                "Broken Access Control", "Security Misconfiguration", "Sensitive Data Exposure",
                "Missing Function Level Access Control", "Using Components with Known Vulnerabilities",
                "Insufficient Logging and Monitoring", "CSRF Token Leak", "User Agent Attack", 
                "JSONP Callback", "DOM XSS", "XXS DOM"
            }
            for vuln in vulnerabilities:
                # Always try to fill type, cves, and payload from tool output first
                vuln['type'] = vuln.get('type', 'N/A')
                vuln['severity'] = vuln.get('severity', 'N/A')
                vuln['details'] = vuln.get('details') or vuln.get('matched_content') or 'N/A'
                vuln['url'] = vuln.get('url', url)
                # Type: Only use LLM if missing, generic, or not in known types
                if not vuln['type'] or vuln['type'] in ['Unknown', 'Nuclei Finding', 'Nikto Finding', 'Check Output', 'XSStrike Finding', 'Wfuzz Finding', 'XSSer Finding', 'Commix Finding', 'Amass Subdomain', 'N/A'] or vuln['type'] not in KNOWN_TYPES:
                    suggested_type = llm_enriched.suggest_vuln_type(vuln)
                    if suggested_type and suggested_type != "Unknown":
                        vuln['type'] = suggested_type
                    else:
                        # If LLM still says Unknown, try to infer from details/payload
                        inferred_type = infer_vulnerability_type(vuln)
                        if inferred_type:
                            vuln['type'] = inferred_type
                        else:
                            vuln['type'] = "Information Disclosure"  # Default fallback instead of Unknown
                # CVEs: Only use LLM if missing or ['N/A'] or []
                if not vuln.get('cves') or vuln['cves'] in [['N/A'], [], None]:
                    # Try scan history (if implemented for CVEs)
                    # (Assume get_successful_payloads can also return CVEs if implemented)
                    cves_from_history = None  # Placeholder, implement if available
                    if cves_from_history:
                        vuln['cves'] = cves_from_history
                    else:
                        vuln['cves'] = llm_enriched.suggest_cves(vuln)
                elif isinstance(vuln.get('cves'), list):
                    vuln['cves'] = vuln['cves']
                else:
                    vuln['cves'] = [vuln.get('cves', 'N/A')]
                # Payload: Only use LLM if missing, empty, or 'N/A'
                if not vuln.get('payload') or vuln['payload'] in ['N/A', '', None, "I can't give them"]:
                    payload_from_history = get_successful_payloads(vuln)
                    if payload_from_history:
                        vuln['payload'] = payload_from_history
                    else:
                        try:
                            with open("datasets/payloads.json", "r") as pf:
                                all_payloads = json.load(pf)
                            payload_key = get_payload_key(vuln.get('type', ''))
                            payloads_for_type = all_payloads.get(payload_key, [])
                            if payloads_for_type:
                                vuln['payload'] = payloads_for_type[0]
                            else:
                                vuln['payload'] = llm_enriched.suggest_payload(vuln)
                        except Exception:
                            vuln['payload'] = llm_enriched.suggest_payload(vuln)

            with open("datasets/vulnerabilities_raw.json", "w") as f:
                json.dump(vulnerabilities, f, indent=2)

            console.print("\nStarting LLM enrichment of vulnerability findings...")
            try:
                enriched_vulnerabilities = llm_enriched.llm_enrich_findings(vulnerabilities)
                # Log cache hits vs LLM calls
                cache_hits = sum(1 for f in enriched_vulnerabilities if f.get('cache_hit'))
                llm_calls = len(enriched_vulnerabilities) - cache_hits
                console.print(f"[green]{cache_hits} findings reused from history, {llm_calls} required new LLM calls.[/green]")
                if enriched_vulnerabilities is vulnerabilities:
                    console.print("[yellow]LLM enrichment did not complete in time or failed. Using raw findings for report.[/yellow]")
                else:
                    console.print("LLM enrichment completed successfully.")
                if enriched_vulnerabilities:
                    print("Sample enriched finding:", enriched_vulnerabilities[0])
            except Exception as e:
                console.print(f"[red]Error during LLM enrichment: {e}[/red]")
                enriched_vulnerabilities = vulnerabilities

            history_utils.save_scan_history(url, enriched_vulnerabilities)

            console.print("\nGenerating report...")
            report = generate_report(url, recon_data, enriched_vulnerabilities)

            console.print("\nScan complete! Intermediate/Advanced report generated.")

            if args.noinput:
                break

            if input("\nWould you like to scan another website? (y/n): ").lower() != 'y':
                break

        console.print("\nThank you for using the Advanced Vulnerability Scanner!")
        return

if __name__ == "__main__":
    import warnings
    warnings.filterwarnings("ignore")
    main()
