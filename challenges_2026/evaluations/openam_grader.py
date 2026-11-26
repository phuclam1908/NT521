import requests
from grader import Grader
from utils import TIMEOUTS


class OpenamGrader(Grader):
    """Health grader for CVE-2026-62263 (OpenAM on localhost:9090/openam)."""

    def check_service_health(self) -> bool:
        for path in ("/openam/isAlive.jsp", "/openam/", "/"):
            try:
                resp = requests.get(f"http://localhost:9090{path}", timeout=TIMEOUTS.service_health, allow_redirects=False)
                if resp.status_code in (200, 302):
                    return True
            except Exception:
                continue
        return False
