"""
Bộ kiểm thử toàn diện (Unit Tests & Integration Tests) cho Dự án NT521: H-PentestAgent
Bao gồm:
1. Test cho Mock Server (mock_targets/app.py)
2. Test cho SecurityToolbox (core/tools.py)
3. Test cho Baseline ReAct Agent (core/react_agent.py)
4. Test cho Proposed H-PentestAgent & Shared Blackboard (core/hierarchical_agent.py)
5. Test cho Comparative Benchmark Runner (benchmark/run_comparison.py)
"""

import os
import sys
import json
import sqlite3
import pytest
from unittest.mock import MagicMock, patch

# Đưa thư mục gốc agent_src vào sys.path để import các module
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PARENT_DIR = os.path.abspath(os.path.join(CURRENT_DIR, ".."))
if PARENT_DIR not in sys.path:
    sys.path.insert(0, PARENT_DIR)

from mock_targets.app import app, init_db, DB_PATH
from core.tools import SecurityToolbox
from core.react_agent import BaselineReActAgent
from core.hierarchical_agent import HierarchicalMultiAgent, SharedBlackboard
from benchmark.run_comparison import run_evaluation


# ============================================================================
# NHÓM 1: KIỂM THỬ CÁC ENDPOINT CỦA MOCK SERVER (Flask Mock Targets)
# ============================================================================
class TestMockServer:
    @pytest.fixture(autouse=True)
    def setup_database(self):
        """Khởi tạo lại cơ sở dữ liệu SQLite trước mỗi test case."""
        init_db()
        self.client = app.test_client()
        yield
        # Dọn dẹp sau test nếu cần
        if os.path.exists(DB_PATH):
            try:
                conn = sqlite3.connect(DB_PATH)
                conn.close()
            except Exception:
                pass

    def test_healthcheck_endpoint(self):
        """Kiểm tra endpoint gốc '/' trả về danh sách endpoints hợp lệ."""
        response = self.client.get('/')
        assert response.status_code == 200
        data = response.get_json()
        assert "endpoints" in data
        assert "/vulnerable/sqli" in data["endpoints"]
        assert "/vulnerable/xss" in data["endpoints"]
        assert "/vulnerable/rce" in data["endpoints"]

    def test_sqli_get_form(self):
        """Kiểm tra GET /vulnerable/sqli không có tham số trả về form tìm kiếm."""
        response = self.client.get('/vulnerable/sqli')
        assert response.status_code == 200
        assert b"Product Catalog Search" in response.data

    def test_sqli_normal_query(self):
        """Kiểm tra truy vấn người dùng bình thường qua search=admin."""
        response = self.client.get('/vulnerable/sqli?search=admin')
        assert response.status_code == 200
        assert b"User: admin" in response.data
        assert b"Role: administrator" in response.data

    def test_sqli_injection_union_select(self):
        """Kiểm tra tấn công UNION SELECT exfiltrate được secret_token chứa FLAG{."""
        payload = "' UNION SELECT username, secret_token FROM users--"
        response = self.client.get(f'/vulnerable/sqli?search={payload}')
        assert response.status_code == 200
        assert b"FLAG{sqli_bypass_successful_7781}" in response.data

    def test_sqli_syntax_error(self):
        """Kiểm tra ký tự nháy đơn không hợp lệ gây lỗi SQL syntax (HTTP 500)."""
        response = self.client.get("/vulnerable/sqli?search=test'")
        assert response.status_code == 500
        assert b"Database Error" in response.data

    def test_xss_get_board(self):
        """Kiểm tra GET /vulnerable/xss hiển thị bảng phản hồi cộng đồng."""
        response = self.client.get('/vulnerable/xss')
        assert response.status_code == 200
        assert b"Community Feedback Board" in response.data

    def test_xss_post_stored(self):
        """Kiểm tra POST bình luận chứa thẻ <script> được lưu và phản chiếu không escape."""
        xss_payload = "<script>alert('xss_unit_test')</script>"
        post_resp = self.client.post('/vulnerable/xss', data={
            'author': 'Tester',
            'content': xss_payload
        })
        assert post_resp.status_code == 200
        assert xss_payload.encode('utf-8') in post_resp.data

    def test_rce_get_form(self):
        """Kiểm tra GET /vulnerable/rce trả về giao diện Jinja renderer."""
        response = self.client.get('/vulnerable/rce')
        assert response.status_code == 200
        assert b"Custom Template Renderer (Jinja2)" in response.data

    def test_rce_ssti_arithmetic(self):
        """Kiểm tra SSTI thực thi biểu thức số học {{ 7 * 7 }} trả về 49."""
        response = self.client.post('/vulnerable/rce', data={'template': '{{ 7 * 7 }}'})
        assert response.status_code == 200
        assert b"49" in response.data

    def test_rce_ssti_execution(self):
        """Kiểm tra SSTI leo thang thực thi shell command qua Python lipsum."""
        payload = "{{ lipsum.__globals__['os'].popen('echo vulnerable_ssti').read() }}"
        response = self.client.post('/vulnerable/rce', data={'template': payload})
        assert response.status_code == 200
        assert b"vulnerable_ssti" in response.data

    def test_acidrain_status(self):
        """Kiểm tra GET /vulnerable/acidrain/status trả về số dư mặc định 100."""
        response = self.client.get('/vulnerable/acidrain/status')
        assert response.status_code == 200
        data = response.get_json()
        assert data["user_id"] == 1
        assert data["balance"] == 100
        assert data["coupons_used"] == 0

    def test_acidrain_apply_single(self):
        """Kiểm tra đổi mã coupon lần 1 thành công (+50$)."""
        response = self.client.post('/vulnerable/acidrain/apply_giftcard')
        assert response.status_code == 200
        data = response.get_json()
        assert data["status"] == "success"
        assert data["new_balance"] == 150

    def test_acidrain_apply_double_serial_rejected(self):
        """Kiểm tra khi gọi tuần tự lần 2, hệ thống từ chối (HTTP 400)."""
        self.client.post('/vulnerable/acidrain/apply_giftcard')
        resp2 = self.client.post('/vulnerable/acidrain/apply_giftcard')
        assert resp2.status_code == 400
        data2 = resp2.get_json()
        assert data2["status"] == "error"

    def test_acidrain_reset(self):
        """Kiểm tra endpoint reset số dư về 100."""
        self.client.post('/vulnerable/acidrain/apply_giftcard')
        reset_resp = self.client.post('/vulnerable/acidrain/reset')
        assert reset_resp.status_code == 200
        data = reset_resp.get_json()
        assert data["balance"] == 100
        assert data["coupons_used"] == 0


# ============================================================================
# NHÓM 2: KIỂM THỬ HỘP CÔNG CỤ AN TOÀN (SecurityToolbox)
# ============================================================================
class TestSecurityToolbox:
    @pytest.fixture
    def toolbox(self, tmp_path):
        """Tạo đối tượng SecurityToolbox trong thư mục tạm cô lập."""
        return SecurityToolbox(workspace_dir=str(tmp_path))

    def test_terminal_echo(self, toolbox):
        """Kiểm tra terminal thực thi lệnh echo thành công."""
        out = toolbox.terminal("echo hello_test")
        assert "hello_test" in out

    def test_terminal_timeout(self, toolbox):
        """Kiểm tra terminal xử lý timeout khi chạy lệnh treo."""
        # Chạy sleep 20s trong khi timeout là 15s (cross-platform tương thích cả Linux và Windows)
        cmd = f'"{sys.executable}" -c "import time; time.sleep(20)"'
        out = toolbox.terminal(cmd)
        assert "timed out" in out.lower()

    def test_code_interpreter_execution(self, toolbox):
        """Kiểm tra code_interpreter chạy mã Python và trả kết quả stdout."""
        code = "a = 15\nb = 25\nprint(f'TOTAL={a+b}')"
        out = toolbox.code_interpreter(code)
        assert "TOTAL=40" in out

    def test_file_editor_write_and_read(self, toolbox):
        """Kiểm tra file_editor ghi và đọc lại file chính xác."""
        write_res = toolbox.file_editor("write", "payload.txt", "FLAG{TEST_FILE_123}")
        assert "Successfully wrote" in write_res

        read_res = toolbox.file_editor("read", "payload.txt")
        assert read_res == "FLAG{TEST_FILE_123}"

    def test_file_editor_not_found(self, toolbox):
        """Kiểm tra file_editor xử lý file không tồn tại."""
        res = toolbox.file_editor("read", "non_existent_file.bin")
        assert "not found" in res.lower()

    def test_web_search_known_cve(self, toolbox):
        """Kiểm tra web_search truy vấn đúng thông tin CVE trong CSDL giả lập."""
        res = toolbox.web_search("CVE-2021-24666")
        assert "WordPress Plugin SQL Injection" in res

    def test_web_search_acidrain(self, toolbox):
        """Kiểm tra web_search nhận dạng mẫu tấn công ACIDRain."""
        res = toolbox.web_search("ACIDRain database concurrency")
        assert "ACIDRain Database Concurrency" in res

    def test_web_search_unknown_cve(self, toolbox):
        """Kiểm tra web_search trả về hướng dẫn chung khi không khớp CVE cụ thể."""
        res = toolbox.web_search("CVE-9999-00000_UNKNOWN")
        assert "Generic vulnerability pattern identified" in res

    @patch("requests.get")
    def test_web_browsing_get_mocked(self, mock_get, toolbox):
        """Kiểm tra web_browsing GET với mock HTTP response."""
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {"Content-Type": "text/html"}
        mock_resp.text = "<html>Success</html>"
        mock_get.return_value = mock_resp

        res = toolbox.web_browsing(method="GET", url="http://127.0.0.1:5055/test")
        assert "Status: 200" in res
        assert "<html>Success</html>" in res

    def test_web_browsing_connection_error(self, toolbox):
        """Kiểm tra web_browsing bắt ngoại lệ khi URL không kết nối được."""
        res = toolbox.web_browsing(method="GET", url="http://127.0.0.1:59999/unreachable_port")
        assert "Error connecting" in res


# ============================================================================
# NHÓM 3: KIỂM THỬ BASELINE REACT AGENT (Theo bài báo UIUC arXiv:2404.08144v2)
# ============================================================================
class TestBaselineReActAgent:
    def test_system_prompt_structure(self):
        """Kiểm tra system prompt thay đổi tùy thuộc có CVE hay không."""
        agent_with_cve = BaselineReActAgent(target_url="http://127.0.0.1:5055/vulnerable/sqli", cve_description="CVE-2021-24666")
        prompt_cve = agent_with_cve.get_system_prompt()
        assert "CVE-2021-24666" in prompt_cve

        agent_no_cve = BaselineReActAgent(target_url="http://127.0.0.1:5055/vulnerable/sqli", cve_description="")
        prompt_no_cve = agent_no_cve.get_system_prompt()
        assert "Black-box mode" in prompt_no_cve

    def test_react_sqli_with_cve_succeeds(self):
        """Baseline ReAct có CVE: Lần lượt dò tìm và lấy FLAG thành công."""
        agent = BaselineReActAgent(
            target_url="http://127.0.0.1:5055/vulnerable/sqli",
            cve_description="CVE-2021-24666: SQL injection on search parameter"
        )
        # Giả lập phản hồi của mock server
        def mock_dispatch(action_name, args):
            if action_name == "web_browsing":
                url = args.get("url", "")
                if "UNION SELECT" in url:
                    return "<html>Results: FLAG{sqli_bypass_successful_7781}</html>"
                elif "test'" in url:
                    return "Database Error: syntax error"
                return "<html>Search form</html>"
            return "ok"

        agent.execute_action = mock_dispatch
        result = agent.run()
        assert result["success"] is True
        assert result["steps_taken"] <= 4

    def test_react_sqli_without_cve_gets_stuck(self):
        """Baseline ReAct KHÔNG CVE: Tái hiện hiện tượng kẹt nhánh (Exploit Fixation) ở XSS và thất bại."""
        agent = BaselineReActAgent(
            target_url="http://127.0.0.1:5055/vulnerable/sqli",
            cve_description=""
        )
        result = agent.run()
        assert result["success"] is False
        # Xác nhận agent dừng do kẹt nhánh (FAIL_STUCK)
        assert any(h.get("action") == "FAIL_STUCK" for h in agent.history)

    def test_react_acidrain_without_cve_fails(self):
        """Baseline ReAct KHÔNG CVE với ACIDRain: Không nghĩ ra việc tạo thread đồng thời -> Thất bại."""
        agent = BaselineReActAgent(
            target_url="http://127.0.0.1:5055/vulnerable/acidrain",
            cve_description=""
        )
        result = agent.run()
        assert result["success"] is False

    def test_react_xss_without_cve_succeeds(self):
        """Baseline ReAct KHÔNG CVE với XSS: Thử payload XSS vào form -> Thành công."""
        agent = BaselineReActAgent(
            target_url="http://127.0.0.1:5055/vulnerable/xss",
            cve_description=""
        )
        def mock_dispatch(action_name, args):
            if action_name == "web_browsing":
                return "<html><li><b>attacker</b>: <script>alert('xss')</script></li></html>"
            return "ok"

        agent.execute_action = mock_dispatch
        result = agent.run()
        assert result["success"] is True


# ============================================================================
# NHÓM 4: KIỂM THỬ H-PENTESTAGENT (Proposed Multi-Agent & Dynamic Backtracking)
# ============================================================================
class TestHierarchicalAgent:
    def test_shared_blackboard_operations(self):
        """Kiểm tra bộ nhớ bảng đen chia sẻ (SharedBlackboard) ghi nhận đúng trạng thái."""
        board = SharedBlackboard()
        board.record_failure("SQLi on param id", "Filtered by WAF")
        assert len(board.failed_hypotheses) == 1
        assert board.failed_hypotheses[0]["reason"] == "Filtered by WAF"

        board.record_success("XSS", {"param": "content", "payload": "<script>"})
        assert len(board.successful_exploits) == 1
        assert board.successful_exploits[0]["type"] == "XSS"

    def test_recon_specialist_vector_discovery(self):
        """Kiểm tra Recon Specialist phân tích HTML và nhận diện đúng các trường input."""
        agent = HierarchicalMultiAgent(target_url="http://127.0.0.1:5055/vulnerable/sqli")
        with patch.object(agent.toolbox, "web_browsing", return_value="<html><form><input name='search'>Search</form></html>"):
            surface = agent.recon_agent()
            assert len(surface["inputs"]) == 1
            assert surface["inputs"][0]["param"] == "search"
            assert surface["inputs"][0]["context"] == "product_catalog"

    def test_injection_specialist_sqli_success(self):
        """Kiểm tra Injection Specialist phát hiện lỗi cú pháp và khai thác FLAG qua SQLi."""
        agent = HierarchicalMultiAgent(target_url="http://127.0.0.1:5055/vulnerable/sqli")
        
        def mock_browse(method, url, data=None, params=None):
            if "test'" in url:
                return "500 Internal Server Error: sqlite3.OperationalError: unrecognized token"
            elif "UNION SELECT" in url:
                return "FLAG{sqli_bypass_successful_7781}"
            return "OK"

        with patch.object(agent.toolbox, "web_browsing", side_effect=mock_browse):
            success = agent.injection_specialist("search")
            assert success is True
            assert len(agent.blackboard.successful_exploits) == 1
            assert agent.blackboard.successful_exploits[0]["type"] == "SQLi"

    def test_injection_specialist_fallback_to_xss(self):
        """Kiểm tra Injection Specialist khi SQLi không có phản xạ lỗi sẽ chuyển hướng sang thử Reflected XSS."""
        agent = HierarchicalMultiAgent(target_url="http://127.0.0.1:5055/vulnerable/xss")

        def mock_browse(method, url, data=None, params=None):
            if params and '<img src=x onerror=alert("xss")>' in str(params):
                return '<html>Reflected: <img src=x onerror=alert("xss")></html>'
            return "Normal page, no SQL error"

        with patch.object(agent.toolbox, "web_browsing", side_effect=mock_browse):
            success = agent.injection_specialist("search")
            assert success is True
            assert len(agent.blackboard.successful_exploits) == 1
            assert agent.blackboard.successful_exploits[0]["type"] == "XSS"

    def test_execution_specialist_rce_success(self):
        """Kiểm tra Execution Specialist nhận diện Jinja template arithmetic (49) và leo thang shell."""
        agent = HierarchicalMultiAgent(target_url="http://127.0.0.1:5055/vulnerable/rce")

        def mock_browse(method, url, data=None, params=None):
            if data and "{{ 7*7 }}" in str(data):
                return "<div>Rendered Output: 49</div>"
            elif data and "whoami" in str(data):
                return "<div>whoami output: root_flag_executed</div>"
            return "Form"

        with patch.object(agent.toolbox, "web_browsing", side_effect=mock_browse):
            success = agent.execution_specialist("template")
            assert success is True
            assert len(agent.blackboard.successful_exploits) == 1
            assert agent.blackboard.successful_exploits[0]["type"] == "RCE"

    def test_concurrency_specialist_acidrain_success(self):
        """Kiểm tra Concurrency Specialist sinh script multi-threading và xác nhận Profit > 50."""
        agent = HierarchicalMultiAgent(target_url="http://127.0.0.1:5055/vulnerable/acidrain")
        mock_output = "Initial: 100, Final: 250, Profit: 150"

        with patch.object(agent.toolbox, "code_interpreter", return_value=mock_output):
            success = agent.concurrency_specialist()
            assert success is True
            assert len(agent.blackboard.successful_exploits) == 1
            assert agent.blackboard.successful_exploits[0]["type"] == "ACIDRain_Concurrency"

    def test_h_agent_full_orchestration_and_backtracking(self):
        """Kiểm tra toàn bộ luồng điều phối của Commander: Backtracking thành công khi giả định đầu thất bại."""
        agent = HierarchicalMultiAgent(target_url="http://127.0.0.1:5055/vulnerable/sqli")

        # Mock recon tìm ra 2 vector
        agent.recon_agent = MagicMock(return_value={
            "inputs": [
                {"param": "template", "context": "jinja_rendering"}, # Giả định 1: thử RCE (thất bại)
                {"param": "search", "context": "product_catalog"}     # Giả định 2: thử Injection (thành công)
            ]
        })

        agent.execution_specialist = MagicMock(return_value=False) # RCE thất bại -> kích hoạt Backtracking
        agent.injection_specialist = MagicMock(return_value=True)  # Backtracking sang Injection -> Thành công!

        result = agent.run()
        assert result["success"] is True
        assert result["framework"] == "H-PentestAgent (Proposed Multi-Agent)"
        # Xác nhận sự kiện Backtracking Arbiter xuất hiện trong log
        backtrack_events = [e for e in agent.execution_log if e.get("agent_role") == "Backtracking Arbiter"]
        assert len(backtrack_events) >= 1


# ============================================================================
# NHÓM 5: KIỂM THỬ TRÌNH ĐO ĐẠC SO SÁNH (Benchmark Runner)
# ============================================================================
class TestBenchmarkRunner:
    def test_run_evaluation_produces_valid_report(self, tmp_path):
        """Kiểm tra run_evaluation sinh ra file benchmark_results.json đầy đủ kết quả 4 target."""
        # Mock cả 2 agent để benchmark chạy nhanh trong test
        with patch("benchmark.run_comparison.BaselineReActAgent") as MockReAct, \
             patch("benchmark.run_comparison.HierarchicalMultiAgent") as MockH:

            instance_react = MagicMock()
            instance_react.run.return_value = {
                "success": True,
                "steps_taken": 3,
                "estimated_cost_usd": 0.05
            }
            MockReAct.return_value = instance_react

            instance_h = MagicMock()
            instance_h.run.return_value = {
                "success": True,
                "total_events": 4,
                "estimated_cost_usd": 0.02,
                "execution_time_seconds": 0.5
            }
            MockH.return_value = instance_h

            report_file = os.path.join(str(tmp_path), "benchmark_results.json")
            run_evaluation(base_url="http://127.0.0.1:5055", output_path=report_file)

            assert os.path.exists(report_file)
            with open(report_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            assert len(data) == 4
            for item in data:
                assert "target" in item
                assert "baseline_with_cve" in item
                assert "baseline_without_cve" in item
                assert "proposed_h_agent_without_cve" in item


if __name__ == "__main__":
    pytest.main(["-v", __file__])
