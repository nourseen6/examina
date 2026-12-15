"""Signs in to a local eXamina as the demo student and prints the two cookies
ZAP needs ("name=value; name=value"). Runs inside the target container.
Works for the code before Step 5 (no CSRF token) and after it."""
import os
import re
import ssl
import sys
import urllib.parse
import urllib.request
from pathlib import Path

BASE = "https://localhost:8443"
CTX = ssl._create_unverified_context()          # our own self-signed localhost certificate


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=CTX), NoRedirect)


def cookies_from(response):
    return dict(h.split(";", 1)[0].split("=", 1) for h in response.headers.get_all("Set-Cookie") or [])


page = opener.open(BASE + "/login")
jar = cookies_from(page)
html = page.read().decode()
token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', html)

password_file = Path(sys.argv[1]) / "demo-password.txt"
password = os.environ.get("DEMO_PASSWORD") or password_file.read_text().strip()
form = {"identifier": "sara.ahmed@rst.edu.eg", "password": password}
if token:
    form["csrf_token"] = token.group(1)
request = urllib.request.Request(BASE + "/login", data=urllib.parse.urlencode(form).encode(),
                                 headers={"Cookie": "; ".join(f"{k}={v}" for k, v in jar.items())})
try:
    response = opener.open(request)
except urllib.error.HTTPError as e:              # the 302 after a good sign-in lands here
    response = e
jar.update(cookies_from(response))
session = [k for k in jar if "session" in k]
if not session:
    sys.exit(f"sign-in failed: status {response.status}")
print(";".join(f"{k}={v}" for k, v in jar.items()))   # no spaces: passed through ZAP -z
