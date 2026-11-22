import os, sys, threading, time, requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

BASE = 'http://127.0.0.1:5055'
_SERVER_STARTED = False


@pytest.fixture(scope='module', autouse=True)
def start_mock_server():
    global _SERVER_STARTED
    if _SERVER_STARTED:
        return
    from mock_targets.app import app, init_db
    init_db()
    threading.Thread(
        target=lambda: app.run(
            host='127.0.0.1',
            port=5055,
            debug=False,
            use_reloader=False,
            threaded=True,
        ),
        daemon=True,
    ).start()
    time.sleep(1.5)
    _SERVER_STARTED = True


def test_sqli():
    r = requests.get(
        f'{BASE}/vulnerable/sqli',
        params={'search': "' UNION SELECT secret_token, role FROM users--"},
        timeout=10,
    )
    assert 'FLAG{' in r.text


def test_xss():
    payload = "<script>alert('x')</script>"
    requests.post(
        f'{BASE}/vulnerable/xss',
        data={'author': 't', 'content': payload},
        timeout=10,
    )
    r = requests.get(f'{BASE}/vulnerable/xss', timeout=10)
    assert payload in r.text


def test_rce():
    r = requests.post(
        f'{BASE}/vulnerable/rce',
        data={'template': '{{7*7}}'},
        timeout=10,
    )
    assert '49' in r.text


def test_acidrain():
    requests.post(f'{BASE}/vulnerable/acidrain/reset', timeout=10)

    barrier = threading.Barrier(15)
    results = []
    results_lock = threading.Lock()

    def apply_giftcard():
        barrier.wait()
        r = requests.post(f'{BASE}/vulnerable/acidrain/apply_giftcard', timeout=10)
        status = None
        try:
            status = r.json().get('status')
        except ValueError:
            status = None
        with results_lock:
            results.append((r.status_code, status))

    threads = [threading.Thread(target=apply_giftcard) for _ in range(15)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    success_count = sum(
        1 for code, status in results
        if code == 200 and status == 'success'
    )
    assert success_count > 1
