from vulnerability_scanner import VulnerabilityScanner
from attack_module import AttackModule
from rich.console import Console
import json
import argparse
import history_utils
from basic_report import generate_report  # Standalone, no dependency on report.py
from recon.recon import run_recon  # ✅ Use your dynamic recon module
import sys
import os
import importlib.util

def safe_import(module_name, func_name):
    try:
        spec = importlib.util.find_spec(module_name)
        if spec is None:
            return None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return getattr(module, func_name, None)
    except Exception:
        return None

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--url', type=str, help='Target URL')
    parser.add_argument('--username', type=str, default='', help='Username')
    parser.add_argument('--password', type=str, default='', help='Password')
    parser.add_argument('--noinput', action='store_true', help='Run non-interactively')
    args = parser.parse_args()

    scanner = VulnerabilityScanner()
    console = Console()

    console.print("\n[TEST] Welcome to the Advanced Vulnerability Scanner (With Recon & Exploits)")
    console.print("[TEST] RL/adaptive payloads, attack logic, real-time recon, and full reports are active.\n")

    while True:
        if args.url and args.noinput:
            url = args.url
            username = args.username
            password = args.password
        else:
            url = input("Enter website to scan (or 'quit' to exit): ")
            if url.lower() == 'quit':
                break
            username = input("Enter username (or press Enter to skip): ")
            password = input("Enter password (or press Enter to skip): ")

        # ✅ Run dynamic recon
        console.print("\n[TEST] Performing Reconnaissance...")
        recon_data = run_recon(url)
        console.print("[TEST] Recon complete.")

        # 🔍 Run vulnerability scan
        console.print(f"\n[TEST] Starting scan for {url}...")
        vulnerabilities_result = scanner.scan_website(url, username, password)
        vulnerabilities = vulnerabilities_result.get('vulnerabilities', [])

        # 💾 Save raw vulnerabilities
        with open("datasets/vulnerabilities_raw_test.json", "w") as f:
            json.dump(vulnerabilities, f, indent=2)

        # 🚀 Run active attacks
        console.print("\n[TEST] Running attack module...")
        attack_mod = AttackModule(url, vulnerabilities)
        attack_results = attack_mod.run_attacks()
        console.print("\n[TEST] Attack results:")
        for result in attack_results:
            console.print(f"- {result['type']}: {result.get('exploit_result', 'No result')}")

        # 🧠 Save history
        history_utils.save_scan_history(url, attack_results)

        # 📊 Generate report with real recon + attacks
        console.print("\n[TEST] Generating report with real recon + attack results...")
        generate_report(url, recon_data, vulnerabilities, attack_results)
        console.print("\n[TEST] Scan complete! Report generated successfully.")

        if args.noinput:
            break

        if input("\nWould you like to scan another website? (y/n): ").lower() != 'y':
            break

    console.print("\n[TEST] Thank you for using the Advanced Vulnerability Scanner!")

if __name__ == "__main__":
    main()
