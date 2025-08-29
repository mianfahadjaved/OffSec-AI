# OffSec AI - Advanced AI-Powered Vulnerability Scanner

[![Python](https://img.shields.io/badge/Python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![OffSec](https://img.shields.io/badge/OffSec-AI%20Tool-red.svg)](https://www.offensive-security.com/)

> **Advanced AI-Powered Web Application Vulnerability Scanner with Machine Learning, LLM Integration, and Reinforcement Learning**

## 🚀 Quick Start (Kali Linux)

### Prerequisites
- **Python**: 3.9.x or 3.10.x (not 3.11+ - TensorFlow 2.15 compatibility)
- **OS**: Kali Linux (tested on Kali 2024.1+)
- **Permissions**: Root access for system package installation

### 1) Navigate to Project Directory
```bash
cd /path/to/your/offsec-ai
```

### 2) Activate Virtual Environment
```bash
source venv/bin/activate
```

### 3) Run Bootstrap Script (as root)
```bash
sudo bash scripts/bootstrap_kali_fixed.sh
```

This script automatically installs:
- **System Tools**: nmap, nikto, xsser, amass, wfuzz, sqlmap, chromium/chromedriver
- **Python Environment**: Python 3.10.1, virtual environment, pip dependencies
- **AI Components**: Ollama daemon with Llama 2 model
- **Data Structure**: Creates and configures `datasets/` folder

### 4) Verify Installation
```bash
# Check Python version
python --version

# Verify TensorFlow
python -c "import tensorflow as tf; print('TensorFlow:', tf.__version__)"

# Check Ollama status
systemctl status ollama
ollama list
```

### 5) Fix Keras Warning (Optional)
If you see a warning about HDF5 file format during scans, the system will automatically create a new `.keras` model file on the next run, eliminating the warning.

### 6) Run Your First Scan
```bash
python main.py
```

---

## ✨ Key Features

### 🔍 **Advanced Vulnerability Detection**
- **40+ Vulnerability Types** including SQL Injection, XSS, SSRF, LFI/RFI, JWT attacks, and more
- **AI-Powered Classification** using LLM integration for accurate vulnerability categorization
- **Zero "Unknown" Vulnerabilities** - intelligent fallback classification system
- **Multi-Mode Scanning**: Basic, Intermediate, and Advanced scanning capabilities

### 🤖 **AI & Machine Learning**
- **LLM Integration** for vulnerability type suggestion and remediation
- **Reinforcement Learning Agent** for adaptive payload selection
- **Intelligent Payload Management** with historical learning
- **Dynamic Vulnerability Classification** based on context and payload analysis

### 🎯 **Comprehensive Coverage**
- **Web Application Security Testing**
- **API Security Assessment**
- **Cloud Security Testing** (S3 buckets, cloud storage)
- **Mobile API Security**
- **Network Service Enumeration**

### 📊 **Advanced Reporting & Analytics**
- **HTML Vulnerability Reports** with detailed findings
- **Scan History Management** with learning capabilities
- **Payload Success Tracking** for continuous improvement
- **Comprehensive Logging** and audit trails

## 🏗️ Architecture

```
OffSec AI/
├── 📁 Core Scanner
│   ├── basic_main.py          # Basic vulnerability scanning
│   ├── advanced_main.py       # Advanced AI-powered scanning
│   ├── main.py               # Main entry point
│   └── ci_scan.py            # Continuous Integration scanning
├── 🤖 AI Components
│   ├── llm_enriched.py       # LLM integration & enrichment
│   ├── reinforcement_learning.py  # RL agent for payload selection
│   └── vulnerability_scanner_extensions.py  # Extended capabilities
├── 🎯 Attack Modules
│   ├── attack_module.py      # Exploitation framework
│   └── vulnerability_scanner.py  # Core scanning engine
├── 📊 Data & History
│   ├── datasets/             # Centralized data storage
│   ├── history_utils.py      # Scan history management
│   └── report.py            # Report generation
└── 🛠️ Utilities
    ├── recon/               # Reconnaissance tools
    ├── watcher.py          # File monitoring
    └── requirements.txt    # Dependencies
```

## 🚀 Installation

### Prerequisites
- Python 3.9 or 3.10 (not 3.11+ due to TensorFlow compatibility)
- pip package manager
- Internet connection for LLM API access
- Root access (for Kali Linux setup)

### Alternative Installation (Non-Kali)
```bash
# Clone the repository
git clone https://github.com/yourusername/offsec-ai.git
cd offsec-ai

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Set up your LLM API key (optional)
export OPENAI_API_KEY="your-api-key-here"
```

### Dependencies
```bash
pip install requests rich tensorflow numpy pandas
pip install openai  # For LLM integration
```

## 📖 Usage

### Basic Vulnerability Scan
```bash
python basic_main.py --url https://target.com
```

### Advanced AI-Powered Scan
```bash
python advanced_main.py --url https://target.com --mode advanced
```

### Comprehensive Security Assessment
```bash
python main.py --url https://target.com --recon --extensions
```

### Continuous Integration Scanning
```bash
python ci_scan.py https://target.com [username] [password]
```

### Command Line Options
```bash
python advanced_main.py --help

Options:
  --url TEXT           Target URL to scan
  --mode TEXT          Scan mode: basic, intermediate, advanced
  --recon              Enable reconnaissance phase
  --extensions         Enable extended vulnerability detection
  --output TEXT        Output file path
  --verbose            Enable verbose logging
```

## 🔧 Configuration

### LLM Integration Setup
```python
# In llm_enriched.py
OPENAI_API_KEY = "your-openai-api-key"
MODEL_NAME = "gpt-4"  # or "gpt-3.5-turbo"
```

### Custom Payloads
```json
// datasets/payloads.json
{
  "sql_injection": [
    "' OR 1=1--",
    "'; DROP TABLE users--",
    "1' UNION SELECT NULL--"
  ],
  "xss": [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "javascript:alert(1)"
  ]
}
```

## 📊 Sample Output

### Vulnerability Report
```html
<!-- Generated HTML report with detailed findings -->
Vulnerability Type: SQL Injection
Severity: High
Description: SQL injection vulnerability detected in login form
Payload: ' OR 1=1--
Parameter: username
Evidence: SQL error in response
Remediation: Use parameterized queries
```

### Console Output
```
[+] Starting advanced vulnerability scan...
[+] LLM integration enabled
[+] Loading historical scan data...
[+] Detected 15 potential vulnerabilities
[+] AI classification: 12 vulnerabilities classified
[+] Generating comprehensive report...
[+] Scan completed in 45.2 seconds
```

## 🎯 Supported Vulnerability Types

| Category | Vulnerabilities |
|----------|----------------|
| **Injection** | SQL Injection, NoSQL Injection, Command Injection, LDAP Injection |
| **XSS** | Reflected XSS, Stored XSS, DOM-based XSS, Blind XSS |
| **File Inclusion** | LFI, RFI, Path Traversal, File Upload |
| **Server-Side** | SSRF, XXE, Template Injection, SSTI |
| **Authentication** | JWT Attacks, API Key Exposure, Default Credentials |
| **Authorization** | IDOR, CORS Misconfig, Missing Security Headers |
| **Business Logic** | Race Conditions, Session Fixation, Cache Poisoning |
| **Cloud Security** | Open Buckets, Unrestricted Downloads |

## 🤖 AI Features

### LLM Integration
- **Vulnerability Classification**: AI-powered type detection
- **Remediation Suggestions**: Intelligent fix recommendations
- **False Positive Reduction**: Context-aware analysis
- **Natural Language Processing**: Human-readable explanations

### Reinforcement Learning
- **Adaptive Payload Selection**: Learns from successful attacks
- **Dynamic Strategy**: Adjusts based on target responses
- **Performance Optimization**: Continuous improvement over time
- **Context-Aware Decisions**: Considers application characteristics

## 📁 Project Structure

```
datasets/                          # Centralized data storage
├── payloads.json                 # Vulnerability payloads
├── scan_history.json            # Historical scan data
├── vulnerabilities_raw.json     # Raw scan results
├── enriched_vulnerabilities.json # LLM-enriched findings
└── recon_result.json            # Reconnaissance data

reports/                          # Generated reports
├── basic_report.html            # Basic scan reports
├── advanced_report.html         # Advanced scan reports
└── final_report.html            # Comprehensive reports
```

## 🔒 Security & Ethics

- **Authorized Testing Only**: Use only on systems you own or have explicit permission to test
- **Responsible Disclosure**: Follow responsible disclosure practices
- **Legal Compliance**: Ensure compliance with local laws and regulations
- **Educational Purpose**: Designed for security research and education

## 🤝 Contributing

We welcome contributions! Please see our [Contributing Guidelines](CONTRIBUTING.md) for details.

### Development Setup
```bash
# Fork and clone
git clone https://github.com/yourusername/offsec-ai.git
cd offsec-ai

# Create feature branch
git checkout -b feature/amazing-feature

# Make changes and test
python -m pytest tests/

# Commit and push
git commit -m "Add amazing feature"
git push origin feature/amazing-feature
```

## 📝 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- **OffSec Community** for inspiration and feedback
- **OpenAI** for LLM integration capabilities
- **Security Researchers** worldwide for vulnerability research
- **Open Source Community** for foundational tools and libraries

## 🔧 Troubleshooting

### Common Issues

#### Keras HDF5 Warning
**Warning**: `UserWarning: You are saving your model as an HDF5 file via model.save(). This file format is considered legacy.`

**Solution**: The system automatically creates a new `.keras` model file on the next run, eliminating this warning. No manual action required.

#### TensorFlow Import Error
**Error**: `ModuleNotFoundError: No module named 'tensorflow'`

**Solution**: Ensure you're in the virtual environment and TensorFlow is installed:
```bash
source venv/bin/activate
python -c "import tensorflow as tf; print('TensorFlow:', tf.__version__)"
```

#### Python Version Compatibility
**Error**: TensorFlow installation fails on Python 3.11+

**Solution**: Use Python 3.9 or 3.10 only. The bootstrap script handles this automatically.

## 📞 Support

- **Issues**: [GitHub Issues](https://github.com/yourusername/offsec-ai/issues)
- **Discussions**: [GitHub Discussions](https://github.com/yourusername/offsec-ai/discussions)
- **Wiki**: [Project Wiki](https://github.com/yourusername/offsec-ai/wiki)

## ⚠️ Disclaimer

This tool is for educational and authorized security testing purposes only. Users are responsible for ensuring they have proper authorization before testing any systems. The authors are not responsible for any misuse of this tool.

---

**Made with ❤️ by the OffSec AI Team**

*Empowering security researchers with AI-powered vulnerability detection*
