import pytest
from unittest.mock import patch, mock_open
from src.core import ScannerEngine

def test_zyxel_detection():
    mock_data = "Dec 10 10:00:00 sshd[123]: Failed password for zyfusr from 1.2.3.4"
    with patch("builtins.open", mock_open(read_data=mock_data)):
        engine = ScannerEngine("fake_auth.log")
        results = engine.run()
        assert len(results) > 0
        assert results[0]['rule_id'] == "CVE-2020-29583"

def test_zoho_detection():
    mock_data = "POST /work/temp/shell.jsp HTTP/1.1 200"
    with patch("builtins.open", mock_open(read_data=mock_data)):
        engine = ScannerEngine("access.log")
        results = engine.run()
        assert any(r['rule_id'] == "CVE-2019-8394" for r in results)
