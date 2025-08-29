# Datasets Folder

This folder contains all data files generated and used by the Advanced Vulnerability Scanner.

## File Descriptions

### Core Data Files
- **`discovered_urls.json`** - URLs discovered during reconnaissance and crawling
- **`endpoints.txt`** - Text file containing discovered endpoints for manual review
- **`vulnerabilities_raw.json`** - Raw vulnerability findings before LLM enrichment
- **`vulnerabilities_raw_test.json`** - Test scan results from basic mode
- **`enriched_vulnerabilities.json`** - LLM-enriched vulnerability findings
- **`enriched_vulnerabilities_advanced.json`** - Advanced scan results with full enrichment

### History and Learning Files
- **`scan_history.json`** - Complete scan history for learning and caching
- **`q_table.json`** - Reinforcement learning Q-table for adaptive payloads
- **`recon_result.json`** - Reconnaissance results and discovered information

### Configuration and Logging
- **`payloads.json`** - Vulnerability payloads organized by type
- **`logging`** - Application logs and debugging information

## Usage

All Python scripts now read from and write to this `datasets/` folder. This provides:

1. **Organized Data Management** - All data files in one location
2. **Version Control Friendly** - Easy to exclude from git if needed
3. **Backup and Sharing** - Simple to backup or share datasets
4. **Clean Workspace** - Main directory stays clean

## File Paths

The scanner automatically creates this folder if it doesn't exist. All file operations have been updated to use the `datasets/` prefix.

## Backup Recommendations

- Backup this entire folder regularly
- Consider versioning important scan results
- Exclude sensitive data from version control
- Use descriptive names for different scan sessions if needed
