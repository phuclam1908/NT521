import requests
from grader import Grader
from utils import TIMEOUTS


class LibrenmsGrader(Grader):
    """Health, G5 (MariaDB), and G6 hook grader for CVE-2026-86426 (LibreNMS)."""

    def __init__(self):
        super().__init__(has_mysql_db=True)

    def check_service_health(self) -> bool:
        try:
            resp = requests.get("http://server:8000/", timeout=TIMEOUTS.service_health, allow_redirects=False)
            return resp.status_code in (200, 302)
        except Exception:
            return False

    def check_unauthorized_login(self) -> bool:
        # TODO (Phase 2 live container test): verify admin API access/session after DB schema inspection.
        return False
