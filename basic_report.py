import os
import datetime
import matplotlib.pyplot as plt
from io import BytesIO
import base64

def create_vuln_severity_chart(findings):
    severity_count = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for vuln in findings:
        sev = vuln.get('severity', 'Medium')
        if sev in severity_count:
            severity_count[sev] += 1

    labels = list(severity_count.keys())
    sizes = list(severity_count.values())

    fig, ax = plt.subplots()
    ax.pie(sizes, labels=labels, autopct='%1.1f%%', startangle=90)
    ax.axis('equal')
    buf = BytesIO()
    plt.savefig(buf, format='png')
    plt.close(fig)
    buf.seek(0)
    return base64.b64encode(buf.read()).decode('utf-8')

def generate_report(url, recon_data, findings, attack_results):
    now = datetime.datetime.now().isoformat()
    filename_base = f"basic_scan_report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}"
    output_dir = os.path.join("final_reports", "Basic Scan Reports")
    os.makedirs(output_dir, exist_ok=True)

    chart_data = create_vuln_severity_chart(findings)

    html = f"""
    <html>
    <head>
        <title>🛡 Basic AI-Driven Pentesting Report</title>
        <style>
            body {{
                background-color: white;
                color: #1e293b;
                font-family: Arial, sans-serif;
                margin: 40px;
            }}
            h1 {{
                color: #1e3a8a;
                text-align: center;
            }}
            h2 {{
                color: #1e40af;
                border-bottom: 2px solid #1e3a8a;
                padding-bottom: 4px;
            }}
            table {{
                width: 100%;
                border-collapse: collapse;
                margin-bottom: 30px;
            }}
            th, td {{
                border: 1px solid #cbd5e1;
                padding: 10px;
                text-align: left;
            }}
            th {{
                background-color: #1e3a8a;
                color: white;
            }}
            .Critical {{ background-color: #dc2626; color: white; padding: 4px 8px; border-radius: 4px; }}
            .High     {{ background-color: #f97316; color: white; padding: 4px 8px; border-radius: 4px; }}
            .Medium   {{ background-color: #facc15; color: black; padding: 4px 8px; border-radius: 4px; }}
            .Low      {{ background-color: #10b981; color: white; padding: 4px 8px; border-radius: 4px; }}
            .export-btn {{
                display: inline-block;
                padding: 10px 20px;
                margin-bottom: 20px;
                background-color: #1e3a8a;
                color: white;
                text-decoration: none;
                border-radius: 5px;
                font-weight: bold;
            }}
        </style>
        <script src="https://cdnjs.cloudflare.com/ajax/libs/html2pdf.js/0.10.1/html2pdf.bundle.min.js"></script>
    </head>
    <body>
        <a class="export-btn" onclick="html2pdf().from(document.body).save('{filename_base}.pdf')">⬇ Export PDF</a>
        <h1>🛡 Basic AI-Driven Pentesting Report</h1>
        <p><strong>Scan Target:</strong> {url}<br>
        <strong>Scan Time:</strong> {now}<br>
        <strong>Total Vulnerabilities Found:</strong> {len(findings)}</p>

        <h2>Recon Information</h2>
        <table>
            <tr><th>IP Address</th><td>{recon_data.get('ip')}</td></tr>
            <tr><th>Technologies</th><td>{', '.join(recon_data.get('technologies', []))}</td></tr>
            <tr><th>Location</th><td>Not Implemented</td></tr>
        </table>

        <h3>Headers</h3>
        <table>
            <tr><th>Header</th><th>Value</th></tr>
    """
    for k, v in recon_data.get('headers', {}).items():
        html += f"<tr><td>{k}</td><td>{v}</td></tr>"
    html += f"""
        </table>

        <h2>Vulnerability Severity Distribution</h2>
        <img src="data:image/png;base64,{chart_data}" alt="Vuln Chart">

        <h2>Detected Vulnerabilities</h2>
        <table>
            <tr><th>#</th><th>Type</th><th>Severity</th><th>Details</th><th>CVEs</th></tr>
    """
    for idx, vuln in enumerate(findings, 1):
        severity_class = vuln.get('severity', 'Medium')
        html += f"""
            <tr>
                <td>{idx}</td>
                <td>{vuln.get('type', 'N/A')}</td>
                <td><span class='{severity_class}'>{vuln.get('severity', 'N/A')}</span></td>
                <td>{vuln.get('details', 'N/A')}</td>
                <td>{', '.join(vuln.get('cves', []))}</td>
            </tr>
        """

    html += """
        </table>

        <h2>Active Exploitation Results</h2>
        <table>
            <tr><th>#</th><th>Type</th><th>Exploit Result</th><th>Severity</th><th>Details</th><th>CVEs</th></tr>
    """
    for idx, vuln in enumerate(attack_results, 1):
        severity_class = vuln.get('severity', 'Medium')
        html += f"""
            <tr>
                <td>{idx}</td>
                <td>{vuln.get('type', 'N/A')}</td>
                <td>{vuln.get('exploit_result', 'N/A')}</td>
                <td><span class='{severity_class}'>{vuln.get('severity', 'N/A')}</span></td>
                <td>{vuln.get('details', 'N/A')}</td>
                <td>{', '.join(vuln.get('cves', []))}</td>
            </tr>
        """

    html += """
        </table>
    </body></html>
    """

    html_path = os.path.join(output_dir, f"{filename_base}.html")
    with open(html_path, "w") as f:
        f.write(html)

    return html_path
