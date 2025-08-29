from datetime import datetime
import base64
import os
import json
import re
from typing import List, Dict
from rich.console import Console
import matplotlib.pyplot as plt
from io import BytesIO

console = Console()

def clean_xml_string(s):
    if not isinstance(s, str):
        s = str(s)
    return re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', '', s)

def generate_report(url: str, recon_data: Dict, findings: List[Dict]) -> str:
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    
    # 🛠️ Ensure directory exists
    output_dir = os.path.join("final_reports", "Intermediate Scan Reports")
    os.makedirs(output_dir, exist_ok=True)

    html_filename = os.path.join(output_dir, f"intermediate_scan_report_{timestamp}.html")

    # Chart 1: Donut chart for severity levels
    severity_levels = ['Critical', 'High', 'Medium', 'Low']
    severity_counts = [sum(1 for f in findings if f['severity'] == s) for s in severity_levels]

    fig1, ax1 = plt.subplots()
    wedges, texts, autotexts = ax1.pie(
        severity_counts, labels=severity_levels, autopct='%1.1f%%',
        startangle=90, pctdistance=0.85
    )
    centre_circle = plt.Circle((0, 0), 0.70, fc='white')
    fig1.gca().add_artist(centre_circle)
    ax1.axis('equal')
    plt.title('Severity Level Distribution')
    buf1 = BytesIO()
    plt.savefig(buf1, format='png')
    buf1.seek(0)
    severity_chart = base64.b64encode(buf1.read()).decode('utf-8')
    plt.close()

    # Chart 2: Vulnerability type pie chart
    vuln_types = [f.get('type', 'Other') for f in findings]
    type_counts = {t: vuln_types.count(t) for t in set(vuln_types)}
    fig2, ax2 = plt.subplots()
    ax2.pie(type_counts.values(), labels=type_counts.keys(), autopct='%1.1f%%', startangle=90)
    ax2.axis('equal')
    plt.title('Vulnerability Type Distribution')
    buf2 = BytesIO()
    plt.savefig(buf2, format='png')
    buf2.seek(0)
    type_chart = base64.b64encode(buf2.read()).decode('utf-8')
    plt.close()

    techs = recon_data.get('technologies', [])

    # HTML report begins
    html = f"""
<html>
<head>
    <title>Intermediate AI-Driven Pentesting Report</title>
    <style>
        body {{ background-color: #ffffff; font-family: Arial, sans-serif; color: #333; }}
        h1 {{ background-color: #004080; color: white; padding: 20px; text-align: center; }}
        h2 {{ color: #004080; }}
        table {{ border-collapse: collapse; width: 100%; margin-bottom: 20px; }}
        th, td {{ border: 1px solid #ddd; padding: 6px; text-align: left; font-size: 13px; }}
        th {{ background-color: #004080; color: white; }}
        tr:nth-child(even) {{ background-color: #f2f2f2; }}
        .btn {{ 
            margin: 20px 0; 
            background-color: #004080; 
            color: white; 
            padding: 10px 20px; 
            border: none; 
            cursor: pointer; 
            border-radius: 6px;
            font-weight: 500;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            transition: all 0.2s ease;
        }}
        .btn:hover {{
            background-color: #003366;
            box-shadow: 0 4px 8px rgba(0,0,0,0.15);
        }}
        img {{ display: block; margin: auto; }}
        /* Compress vulnerabilities table */
        .vuln-table th, .vuln-table td {{
            font-size: 12px;
            padding: 4px 6px;
            max-width: 140px;
            word-break: break-word;
            overflow-wrap: break-word;
            white-space: pre-line;
        }}
        .vuln-table th.type, .vuln-table td.type {{ width: 90px; }}
        .vuln-table th.severity, .vuln-table td.severity {{ width: 60px; }}
        .vuln-table th.details, .vuln-table td.details {{ max-width: 180px; }}
        .vuln-table th.cves, .vuln-table td.cves {{ max-width: 120px; font-size: 11px; }}
        .vuln-table th.payload, .vuln-table td.payload {{ width: 70px; }}
        .vuln-table th.ai, .vuln-table td.ai {{ max-width: 120px; }}
        
        /* Scan Summary Styling */
        .scan-summary {{
            background-color: #f8f9fa;
            border: 1px solid #dee2e6;
            border-radius: 8px;
            padding: 20px;
            margin: 20px 0;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .scan-summary p {{
            margin: 8px 0;
            font-size: 14px;
            color: #495057;
        }}
        .scan-summary strong {{
            color: #004080;
            font-weight: 600;
        }}
    </style>
    <script>function exportPDF() {{ window.print(); }}</script>
</head>
<body>
    <h1>🛡 Intermediate AI-Driven Pentesting Report</h1>
    <button class='btn' onclick='exportPDF()'>Export to PDF</button>
    
    <div class="scan-summary">
        <p><strong>Scan Target:</strong> {url}</p>
        <p><strong>Scan Time:</strong> {datetime.now().strftime('%Y-%m-%dT%H:%M:%S.%f')}</p>
        <p><strong>Total Vulnerabilities Found:</strong> {len(findings)}</p>
    </div>

    <h2>Recon Summary</h2>
    <table>
        <tr><th>Target URL</th><td>{recon_data.get('target_url', url)}</td></tr>
        <tr><th>IP Address</th><td>{recon_data.get('ip', 'N/A')}</td></tr>
        <tr><th>Location</th><td>{recon_data.get('location', 'N/A')}</td></tr>
        <tr><th>Technologies</th><td>{', '.join(techs)}</td></tr>
    </table>

    <h2>HTTP Headers</h2>
    <table>
        <tr><th>Header</th><th>Value</th></tr>
        {''.join(f'<tr><td>{k}</td><td>{v}</td></tr>' for k,v in recon_data.get('headers', {}).items())}
    </table>

    <h2>Donut Chart: Severity Distribution</h2>
    <img src="data:image/png;base64,{severity_chart}" width="600">

    <h2>Pie Chart: Vulnerability Types</h2>
    <img src="data:image/png;base64,{type_chart}" width="600">

    <h2>Detected Vulnerabilities</h2>
    <table class="vuln-table">
        <tr>
            <th class="num">#</th>
            <th class="type">Type</th>
            <th class="severity">Severity</th>
            <th class="details">Details</th>
            <th class="cves">Related CVEs</th>
            <th class="payload">Payload</th>
            <th class="url">Endpoint</th>
            <th class="ai">AI Explanation</th>
        </tr>
    """

    if findings:
        for idx, f in enumerate(findings, 1):
            html += "<tr>"
            html += f"<td class='num'>{idx}</td>"
            html += f"<td class='type'>{f.get('type', '')}</td>"
            html += f"<td class='severity'>{f.get('severity', '')}</td>"
            
            # Clean and display details (remove any remaining ANSI codes)
            details = f.get('details', f.get('matched_content', ''))
            if details:
                # Additional cleaning for any remaining escape codes
                import re
                details = re.sub(r'\[\[[0-9;]*m', '', details)
                details = re.sub(r'\[[0-9;]*m', '', details)
                details = re.sub(r'\s+', ' ', details).strip()
            
            html += f"<td class='details'>{details}</td>"
            html += f"<td class='cves'>{', '.join(f.get('cves', []))}</td>"
            html += f"<td class='payload'>{f.get('payload', '')}</td>"
            
            # Ensure URL column shows the correct endpoint
            vuln_url = f.get('url', '')
            if not vuln_url or vuln_url == 'N/A':
                vuln_url = url  # Fallback to base URL
            html += f"<td class='url'>{vuln_url}</td>"
            
            html += f"<td class='ai'>{f.get('ai_explanation', '')}</td>"
            html += "</tr>"
    else:
        html += "<tr><td colspan='8'>No vulnerabilities found.</td></tr>"

    html += """
    </table>
</body>
</html>
"""

    with open(html_filename, 'w', encoding='utf-8') as f:
        f.write(html)

    console.print(f"\n[green]✅ Report saved to:[/green] {html_filename}")
    return html_filename

def save_report(report: str):
    pass

