# KEV Artifact Scanner (KAS)

## Overview
KAS is a forensic utility for rapid triage of systems potentially compromised via CISA KEV-listed vulnerabilities. It specifically targets:
- **CVE-2020-29583**: Zyxel Hard-coded credentials (`zyfusr`).
- **CVE-2019-8394**: Zoho ManageEngine SDP File Upload.
- **CVE-2020-10189**: Zoho ManageEngine Desktop Central File Upload.

## Features
- **Log Analysis**: Scans auth logs and web server access logs for specific exploitation patterns.
- **Artifact Hunting**: Identifies suspicious file extensions in temporary or sensitive directories.
- **Structured Reporting**: Outputs findings in JSON or human-readable tables via CLI.

## Setup
1. Install dependencies: `pip install -r requirements.txt`
2. Configure paths in `config.yaml`.
3. Run the scanner: `python src/cli.py --path /var/log/`

## CLI Usage
```bash
python src/cli.py --path ./logs --output report.json
```