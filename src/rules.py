from pydantic import BaseModel
from typing import List, Pattern
import re

class DetectionRule(BaseModel):
    id: str
    description: str
    patterns: List[str]
    severity: str

KEV_RULES = [
    DetectionRule(
        id="CVE-2020-29583",
        description="Zyxel hardcoded credential usage (zyfusr)",
        patterns=[r"zyfusr", r"password.*zyfusr"],
        severity="CRITICAL"
    ),
    DetectionRule(
        id="CVE-2019-8394",
        description="Zoho SDP File Upload exploitation attempt",
        patterns=[r"FileUpload\.do", r"/work/temp/.*\.jsp"],
        severity="HIGH"
    ),
    DetectionRule(
        id="CVE-2020-10189",
        description="Zoho Desktop Central FileStorage RCE attempt",
        patterns=[r"mdm/FileStorage", r"/FileStorage.*\.jsp"],
        severity="CRITICAL"
    )
]