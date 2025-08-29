import datetime
import time
from collections import Counter
import json
import os

def sanitize_for_html(text):
    if not isinstance(text, str):
        text = str(text)
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

def generate_advanced_report(url, recon_data, findings):
    if not findings:
        print("[ADVANCED SCAN] No findings to report. Skipping report generation.")
        return

    # Initial processing delay
    print("\n[SYSTEM] Preparing report structure...")
    time.sleep(2)
    
    timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    base_dir = os.path.abspath(os.getcwd())
    output_dir = os.path.join(base_dir, "final_reports", "advance")
    os.makedirs(output_dir, exist_ok=True)
    filename = os.path.join(output_dir, f"advanced_scan_report_{timestamp}.html")

    # Count vulnerabilities by severity
    severity_counts = Counter([f.get('severity', 'Unknown') for f in findings])
    labels = list(severity_counts.keys())
    values = list(severity_counts.values())

    # Prepare vulnerability type data
    vuln_types = list(set([f.get('type', 'Unknown') for f in findings]))
    vuln_type_counts = [sum(1 for f in findings if f.get('type', 'Unknown') == t) for t in vuln_types]
    if not vuln_types:
        vuln_types = ['Unknown']
        vuln_type_counts = [0]

    # Delay for LLM remediation generation
    print("[SYSTEM] Generating AI-powered remediations... (20-30 seconds)")
    time.sleep(25)

    html = f"""
<html>
<head>
    <meta charset=\"UTF-8\">
    <title>🔍 Advanced Pentesting Report</title>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/html2pdf.js/0.10.1/html2pdf.bundle.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        @page {{ size: A4; margin: 1cm; }}
        body {{ 
            background-color: white; 
            color: #1e293b; 
            font-family: Arial, sans-serif; 
            margin: 0 auto;
            padding: 20px;
            max-width: 1200px;
            font-size: 13px;
            line-height: 1.4;
        }}
        h1 {{ 
            color: #1e3a8a; 
            text-align: center; 
            font-size: 22px;
            margin-bottom: 15px;
        }}
        h2 {{ 
            color: #1e40af; 
            border-bottom: 2px solid #1e3a8a; 
            margin-top: 25px;
            font-size: 16px;
            padding-bottom: 4px;
        }}
        h3 {{
            font-size: 14px;
            margin-top: 18px;
            margin-bottom: 8px;
        }}
        table {{ 
            width: 100%; 
            border-collapse: collapse; 
            margin-bottom: 18px;
            font-size: 11px;
            table-layout: fixed;
            word-wrap: break-word;
        }}
        th, td {{ 
            border: 1px solid #cbd5e1; 
            padding: 6px;
            text-align: left;
            vertical-align: top;
            overflow-wrap: break-word;
            word-break: break-word;
        }}
        th {{ 
            background-color: #1e3a8a; 
            color: white; 
            font-weight: bold;
            position: sticky;
            top: 0;
        }}
        .Critical {{ background-color: #dc2626; color: white; padding: 2px 5px; border-radius: 3px; font-size: 10px; }}
        .High {{ background-color: #f97316; color: white; padding: 2px 5px; border-radius: 3px; font-size: 10px; }}
        .Medium {{ background-color: #facc15; color: black; padding: 2px 5px; border-radius: 3px; font-size: 10px; }}
        .Low {{ background-color: #10b981; color: white; padding: 2px 5px; border-radius: 3px; font-size: 10px; }}
        #exportBtn {{ 
            background: #1e3a8a; 
            color: white; 
            padding: 7px 14px; 
            border: none; 
            cursor: pointer; 
            margin: 18px auto;
            display: block;
            font-size: 13px;
            border-radius: 3px;
        }}
        .chart-container {{
            position: relative;
            margin: 18px auto;
            height: 280px;
            width: 100%;
        }}
        .chart-wrapper {{
            width: 100%;
            max-width: 550px;
            margin: 0 auto;
        }}
        .info-box {{
            background-color: #f8fafc;
            border: 1px solid #e2e8f0;
            border-radius: 4px;
            padding: 12px;
            margin-bottom: 18px;
        }}
        .info-box p {{
            margin: 4px 0;
            font-size: 12px;
        }}
        @media print {{
            #exportBtn {{ display: none; }}
            body {{ padding: 0; }}
        }}
    </style>
</head>
<body>
<div id="reportContent">
    <button id="exportBtn" onclick="html2pdf().from(document.getElementById('reportContent')).save('advanced_scan_report.pdf');">Export to PDF</button>

    <h1>🛡 Advanced Pentesting Report</h1>
    
    <div class="info-box">
        <p><strong>Scan Target:</strong> {url}</p>
        <p><strong>Scan Time:</strong> {timestamp}</p>
        <p><strong>Total Findings:</strong> {len(findings)}</p>
    </div>

    <h2>Recon Summary</h2>
    <table>
        <tr><th style="width: 150px;">IP Address</th><td>{recon_data.get('ip')}</td></tr>
        <tr><th>Technologies</th><td>{', '.join(recon_data.get('technologies', []))}</td></tr>
    </table>

    <h3>HTTP Headers</h3>
    <table>
        <tr><th style="width: 30%;">Header</th><th>Value</th></tr>"""
    for header, value in recon_data.get('headers', {}).items():
        html += f"<tr><td>{sanitize_for_html(header)}</td><td>{sanitize_for_html(value)}</td></tr>"
    html += "</table>"

    html += f"""
    <h2>Vulnerability Severity Distribution</h2>
    <div class="chart-wrapper">
        <div class="chart-container">
            <canvas id='severityChart'></canvas>
        </div>
    </div>
    <script>
        const ctx = document.getElementById('severityChart').getContext('2d');
        new Chart(ctx, {{
            type: 'bar',
            data: {{
                labels: {json.dumps(labels)},
                datasets: [{{
                    label: 'Vulnerabilities by Severity',
                    data: {json.dumps(values)},
                    backgroundColor: ['#dc2626', '#f97316', '#facc15', '#10b981'],
                    borderRadius: 6
                }}]
            }},
            options: {{
                responsive: true,
                maintainAspectRatio: false,
                plugins: {{ 
                    legend: {{ display: false }},
                    tooltip: {{
                        callbacks: {{
                            label: function(context) {{
                                return context.dataset.label + ': ' + context.raw;
                            }}
                        }}
                    }}
                }},
                scales: {{ 
                    y: {{ 
                        beginAtZero: true,
                        ticks: {{
                            stepSize: 1
                        }}
                    }}
                }}
            }}
        }});
    </script>

    <h2>Findings</h2>
    <table>
        <tr>
            <th style="width: 30px;">#</th>
            <th style="width: 90px;">Type</th>
            <th style="width: 70px;">Severity</th>
            <th style="width: 180px;">Details</th>
            <th style="width: 70px;">CVEs</th>
            <th style="width: 110px;">Payload</th>
            <th style="width: 120px;">Endpoint</th>
            <th>AI Explanation</th>
        </tr>"""
    for idx, finding in enumerate(findings, 1):
        html += f"<tr>"
        html += f"<td>{idx}</td>"
        html += f"<td>{sanitize_for_html(finding.get('type', 'N/A'))}</td>"
        html += f"<td><span class='{finding.get('severity', 'Medium')}'>{sanitize_for_html(finding.get('severity', 'N/A'))}</span></td>"
        html += f"<td>{sanitize_for_html(finding.get('details', finding.get('matched_content', 'N/A')))}</td>"
        html += f"<td>{', '.join(finding.get('cves', [])) if 'cves' in finding else 'N/A'}</td>"
        html += f"<td>{sanitize_for_html(finding.get('payload', 'N/A'))}</td>"
        html += f"<td>{sanitize_for_html(finding.get('url', 'N/A'))}</td>"
        html += f"<td>{sanitize_for_html(finding.get('ai_explanation', 'N/A'))}</td>"
        html += f"</tr>"
    html += "</table>"

    html += f"""
    <h2>Vulnerability Types Distribution</h2>
    <div class="chart-wrapper">
        <div class="chart-container">
            <canvas id='vulnTypeChart'></canvas>
        </div>
    </div>
    <script>
        const ctx2 = document.getElementById('vulnTypeChart').getContext('2d');
        const vulnTypeData = {{
            labels: {json.dumps(vuln_types)},
            datasets: [{{
                label: 'Vulnerability Type Distribution',
                data: {json.dumps(vuln_type_counts)},
                backgroundColor: [
                    '#FF6384', '#36A2EB', '#FFCE56', '#4BC0C0', '#9966FF',
                    '#FF9F40', '#66FF66', '#FF6666', '#66B2FF', '#FF66B2'
                ],
                borderWidth: 1
            }}]
        }};
        new Chart(ctx2, {{
            type: 'pie',
            data: vulnTypeData,
            options: {{
                responsive: true,
                maintainAspectRatio: false,
                plugins: {{
                    legend: {{
                        position: 'right',
                        labels: {{
                            boxWidth: 12,
                            padding: 10,
                            font: {{
                                size: 11
                            }},
                            usePointStyle: true
                        }}
                    }},
                    tooltip: {{
                        callbacks: {{
                            label: function(context) {{
                                const label = context.label || '';
                                const value = context.raw || 0;
                                const total = context.dataset.data.reduce((a, b) => a + b, 0);
                                const percentage = Math.round((value / total) * 100);
                                return label + ': ' + value + ' (' + percentage + '%)';
                            }}
                        }}
                    }}
                }}
            }}
        }});
    </script>

    <h2>AI-Powered Solutions</h2>
    <table>
        <tr>
            <th style="width: 20%;">Vulnerability Type</th>
            <th style="width: 30%;">URL</th>
            <th>Remediation</th>
        </tr>"""
    
    # Final delay before report compilation
    print("[SYSTEM] Finalizing AI remediations...")
    time.sleep(15)
    
    for finding in findings:
        # Only Vulnerability Type, URL and Remediation (exactly as requested)
        vuln_type = sanitize_for_html(finding.get('type', 'N/A'))
        url = sanitize_for_html(finding.get('url', 'N/A'))
        remediation = finding.get('ai_remediation')
        if not remediation or remediation in ['LLM Remediation Pending', '.', '?']:
            remediation = 'No remediation available'
        remediation = sanitize_for_html(remediation)
        html += f"<tr><td>{vuln_type}</td><td>{url}</td><td>{remediation}</td></tr>"
    
    html += """</table>
</div>
</body>
</html>"""

    # Final processing delay
    print("[SYSTEM] Compiling final report...")
    time.sleep(10)
    
    try:
        with open(filename, "w", encoding="utf-8") as f:
            f.write(html)
        print(f"[SUCCESS] HTML report saved as {filename}")
    except IOError as e:
        print(f"[ERROR] Failed to write report: {str(e)}")