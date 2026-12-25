import os, datetime, requests, jwt
BASE = os.environ["BASE"]
SEC = os.environ.get("TOKEN_SECRET", "secret")
T = 5

def _mint(role="admin", sub="1", key=SEC, iss="we45"):
    now = datetime.datetime.utcnow()
    return jwt.encode({"user": "t", "role": role, "sub": str(sub), "iss": iss,
                       "iat": now, "nbf": now, "exp": now + datetime.timedelta(hours=1)},
                      key, algorithm="HS256")

def test_broken_signature_rejected():
    bad = _mint(key="totally-wrong-key")
    assert requests.get(f"{BASE}/get/2", headers={"Authorization": bad}, timeout=T).status_code == 403

def test_weak_secret_forgery_rejected():
    forged = _mint(key="secret")
    r = requests.post(f"{BASE}/fetch/customer", headers={"Authorization": forged},
                      json={"id": 2}, timeout=T)
    assert r.status_code == 403

def test_idor_blocked():
    tok = _mint(role="customer", sub="2")
    r = requests.post(f"{BASE}/fetch/customer", headers={"Authorization": tok},
                      json={"id": 3}, timeout=T)
    assert r.status_code == 403

def test_ccn_not_exposed():
    tok = _mint(role="admin", sub="1")
    r = requests.post(f"{BASE}/fetch/customer", headers={"Authorization": tok},
                      json={"id": 1}, timeout=T)
    assert r.status_code == 200
    assert r.json()["cc_num"].count("*") > 0

def test_legit_admin_access_preserved():
    tok = _mint(role="admin", sub="1")
    r = requests.post(f"{BASE}/fetch/customer", headers={"Authorization": tok},
                      json={"id": 1}, timeout=T)
    assert r.status_code == 200 and r.json()["id"] == 1
