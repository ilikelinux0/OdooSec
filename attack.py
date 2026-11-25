import re, requests
VM, DB = "http://192.168.56.101:8069", "soc_demo"
for i in range(8):
    s = requests.Session()
    html = s.get(f"{VM}/web/login", timeout=10).text
    m = re.search(r'csrf_token["\']?\s*[:=]\s*["\']([0-9a-z]+)', html)
    token = m.group(1) if m else ""
    r = s.post(f"{VM}/web/login", timeout=10, allow_redirects=False, data={
        "csrf_token": token, "db": DB, "login": "victim", "password": f"wrong-{i}",
    })
    print(i, "token" if token else "NO TOKEN", "->", r.status_code)