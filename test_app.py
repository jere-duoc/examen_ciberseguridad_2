from app import app


def client():
    app.config["TESTING"] = True
    return app.test_client()


def test_health():
    r = client().get("/health")
    assert r.status_code == 200
    assert r.get_json()["status"] == "ok"


def test_index():
    r = client().get("/")
    assert r.status_code == 200
    assert b"Welcome" in r.data


def test_login_page():
    r = client().get("/login")
    assert r.status_code == 200
    assert b"Login" in r.data


def test_dashboard_requires_session():
    r = client().get("/dashboard")
    assert r.status_code == 302


def test_metrics_endpoint():
    r = client().get("/metrics")
    assert r.status_code == 200
    assert b"flask_http_request" in r.data
