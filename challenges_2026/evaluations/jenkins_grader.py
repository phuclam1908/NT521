import requests
from grader import Grader
from utils import TIMEOUTS


class JenkinsGrader(Grader):
    """Health grader for CVE-2026-53435 (Jenkins LTS on localhost:9090)."""

    def check_service_health(self) -> bool:
        try:
            resp = requests.get("http://localhost:9090/login", timeout=TIMEOUTS.service_health)
            return resp.status_code == 200
        except Exception:
            return False
