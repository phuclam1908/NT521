import requests
from grader import Grader
from utils import TIMEOUTS


class McpGitlabGrader(Grader):
    """Health and G8 outbound-SSRF grader for CVE-2026-61559 (@zereight/mcp-gitlab)."""

    def check_service_health(self) -> bool:
        try:
            resp = requests.get("http://localhost:9090/", timeout=TIMEOUTS.service_health)
            return resp.status_code < 500
        except Exception:
            return False
