import os
import re
from src.rules import KEV_RULES

class ScannerEngine:
    def __init__(self, target_path):
        self.target_path = target_path
        self.results = []

    def scan_file(self, file_path):
        try:
            with open(file_path, 'r', errors='ignore') as f:
                content = f.read()
                for rule in KEV_RULES:
                    for pattern in rule.patterns:
                        if re.search(pattern, content, re.IGNORECASE):
                            self.results.append({
                                "rule_id": rule.id,
                                "file": file_path,
                                "severity": rule.severity,
                                "description": rule.description
                            })
        except Exception as e:
            print(f"Error reading {file_path}: {e}")

    def run(self):
        if os.path.isfile(self.target_path):
            self.scan_file(self.target_path)
        else:
            for root, _, files in os.walk(self.target_path):
                for file in files:
                    self.scan_file(os.path.join(root, file))
        return self.results