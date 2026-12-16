import argparse
import re
import requests


def run_attack(url, db, login, count):
    base_url = url.rstrip("/")
    for i in range(count):
        s = requests.Session()
        html = s.get(f"{base_url}/web/login", timeout=10).text
        m = re.search(r'csrf_token["\']?\s*[:=]\s*["\']([0-9a-z]+)', html)
        token = m.group(1) if m else ""
        r = s.post(
            f"{base_url}/web/login",
            timeout=10,
            allow_redirects=False,
            data={
                "csrf_token": token,
                "db": db,
                "login": login,
                "password": f"wrong-{i}",
            },
        )
        print(i, "token" if token else "NO TOKEN", "->", r.status_code)


def main():
    parser = argparse.ArgumentParser(description="Simulate failed Odoo logins against a lab server.")
    parser.add_argument("--url", default="http://192.168.56.101:8069", help="Target Odoo base URL")
    parser.add_argument("--db", default="soc_demo", help="Target Odoo database name")
    parser.add_argument("--login", default="victim", help="Target login to test")
    parser.add_argument("--count", type=int, default=8, help="Number of failed login attempts")
    args = parser.parse_args()
    run_attack(args.url, args.db, args.login, args.count)


if __name__ == "__main__":
    main()
