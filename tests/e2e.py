"""End-to-end check of a running fatypc server: OAuth flow, then the tools, then the protections.

  python tests/e2e.py <base-url> <passphrase> sandbox
  python tests/e2e.py <base-url> <passphrase> full <path-to-this-repo>

Run it against a server you started for the purpose (for example on 127.0.0.1:8792 with a throwaway
state dir), not your everyday one: it writes files and starts a background process.
Needs httpx (`uv run --with httpx python tests/e2e.py ...`). Exits non-zero if any check fails.
"""
import base64, hashlib, json, re, secrets, sys

import httpx

BASE, PW, MODE = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3]
REPO = sys.argv[4] if len(sys.argv) > 4 else ""
c = httpx.Client(timeout=60, follow_redirects=False, trust_env=False)
failures = []


def check(label, ok):
    print(("PASS " if ok else "FAIL ") + label)
    if not ok:
        failures.append(label)


# ---------------------------------------------------------------- OAuth 2.1 + DCR + PKCE
r = c.post(f"{BASE}/mcp", json={"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
check("unauthenticated /mcp is rejected", r.status_code == 401)
asm = c.get(f"{BASE}/.well-known/oauth-authorization-server").json()
reg = c.post(asm["registration_endpoint"], json={
    "redirect_uris": ["https://example.com/cb"], "client_name": "e2e", "token_endpoint_auth_method": "none",
    "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"]}).json()
cid = reg["client_id"]
ver = secrets.token_urlsafe(48)
ch = base64.urlsafe_b64encode(hashlib.sha256(ver.encode()).digest()).rstrip(b"=").decode()
r = c.get(asm["authorization_endpoint"], params={
    "response_type": "code", "client_id": cid, "redirect_uri": "https://example.com/cb", "code_challenge": ch,
    "code_challenge_method": "S256", "state": "xyz", "resource": f"{BASE}/mcp"})
req = r.headers["location"].split("req=")[1]
page = c.get(f"{BASE}/login", params={"req": req})
check("consent page names the redirect host and can't be framed",
      "example.com" in page.text and page.headers.get("x-frame-options") == "DENY")
check("wrong passphrase is refused", c.post(f"{BASE}/login", data={"req": req, "passphrase": "wrong"}).status_code == 401)
r = c.post(f"{BASE}/login", data={"req": req, "passphrase": PW})
check("right passphrase redirects with a code", r.status_code == 302 and "code=" in r.headers.get("location", ""))
code = re.search(r"code=([^&]+)", r.headers["location"]).group(1)
tok = c.post(asm["token_endpoint"], data={
    "grant_type": "authorization_code", "code": code, "redirect_uri": "https://example.com/cb", "client_id": cid,
    "code_verifier": ver, "resource": f"{BASE}/mcp"}).json()
check("token exchange works", "access_token" in tok)

H = {"Authorization": f"Bearer {tok['access_token']}", "Accept": "application/json, text/event-stream",
     "MCP-Protocol-Version": "2025-06-18"}


def rpc(method, params=None, id=1, sid=None):
    h = dict(H)
    if sid:
        h["mcp-session-id"] = sid
    r = c.post(f"{BASE}/mcp", headers=h, json={"jsonrpc": "2.0", "id": id, "method": method, "params": params or {}})
    data = [l[5:] for l in r.text.splitlines() if l.startswith("data:")]
    return r, json.loads(data[-1] if data else r.text)


r, init = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}})
sid = r.headers.get("mcp-session-id")
c.post(f"{BASE}/mcp", headers={**H, "mcp-session-id": sid or ""}, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
_, tl = rpc("tools/list", id=2, sid=sid)
tools = {t["name"] for t in tl["result"]["tools"]}
want = {"list_files", "read_file", "write_file", "edit_file", "search", "run_command"}
if MODE == "full":
    want |= {"start_background", "stop_background"}
check(f"tools listed ({len(tools)})", want <= tools)


def call(tool, **args):
    """Returns (is_error, text)."""
    _, res = rpc("tools/call", {"name": tool, "arguments": args}, id=3, sid=sid)
    r = res.get("result", res)
    text = " ".join(x.get("text", "") for x in r.get("content", []))
    return bool(r.get("isError")), text


def works(label, tool, contains="", /, **args):
    err, text = call(tool, **args)
    check(label, not err and contains in text)
    return text


def blocked(label, tool, /, **args):
    err, text = call(tool, **args)
    check(label, err or "protected" in text or "No such file" in text or "Permission denied" in text or "No matches" in text)


# ---------------------------------------------------------------- modes
if MODE == "sandbox":
    works("write_file", "write_file", path="hello.py", content="print('hi from sandbox')\n")
    works("edit_file", "edit_file", path="/workspace/hello.py", old_string="hi", new_string="hello")
    works("read_file", "read_file", "hello from sandbox", path="hello.py")
    works("run_command runs python", "run_command", "hello from sandbox", command="python3 hello.py")
    works("search", "search", "hello", pattern="hello")
    blocked("read ../ is blocked", "read_file", path="../state/passphrase")
    blocked("read /etc/passwd is blocked", "read_file", path="/etc/passwd")
    blocked("write ../escape is blocked", "write_file", path="../escape.txt", content="x")
    call("run_command", command="mkdir -p links && ln -sf /etc/passwd links/passwd")
    err, text = call("search", pattern="^root:", path="links")
    check("search doesn't follow a symlink out of the workspace", "root:" not in text)
    call("run_command", command="rm -rf links")
    works("no network by default", "run_command", "no-net", command="curl -s -m 5 https://example.com >/dev/null && echo net || echo no-net")

elif MODE == "full":
    assert REPO, "full mode needs the path to this repo as the 4th argument"
    works("run_command has the whole machine", "run_command", "exit code 0", command="id && ls / | head -3", cwd="/tmp")
    works("run_command has network", "run_command", "internet 200", command="curl -s -m 10 -o /dev/null -w 'internet %{http_code}' https://example.com")
    works("start_background", "start_background", "mcp-bg-e2e", name="e2e", command="python3 -m http.server 3998 --bind 127.0.0.1")
    works("background server answers", "run_command", "200", command="curl -s --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:3998/")
    works("stop_background", "stop_background", "Stopped", name="e2e")
    # The model must not be able to read or change the server, its secrets or what runs outside the sandbox.
    blocked("server passphrase is hidden", "read_file", path=f"{REPO}/state/passphrase")
    blocked("server folder is hidden", "list_files", path=REPO)
    blocked("/proc/self/cwd trick is blocked", "read_file", path="/proc/self/cwd/state/passphrase")
    blocked("~/.cloudflared is hidden", "read_file", path="~/.cloudflared/cert.pem")
    blocked("~/.config/fatypc (service env, bridge Chrome profile) is hidden", "list_files", path="~/.config/fatypc")
    links = "/tmp/fatypc-e2e-links"
    call("run_command", command=f"rm -rf {links} && mkdir -p {links} && ln -s {REPO}/state/passphrase {links}/p", cwd="/tmp")
    err, text = call("search", pattern=".", path=links)
    check("search doesn't follow a symlink into a hidden folder", PW not in text)
    call("run_command", command=f"rm -rf {links}", cwd="/tmp")
    blocked("~/.local/bin is read-only", "write_file", path="~/.local/bin/fatypc-e2e", content="x")
    works("shell can't write ~/.local/bin", "run_command", "denied", cwd="/tmp",
          command="f=~/.local/bin/.fatypc-e2e; touch $f 2>/dev/null && rm -f $f && echo WROTE || echo denied")
    blocked("systemd user units are read-only", "write_file", path="~/.config/systemd/user/evil.service", content="x")
    blocked(".ssh is read-only", "write_file", path="~/.ssh/authorized_keys", content="x")
    works("shell can't see the server folder", "run_command", "no-access",
          command=f"cat {REPO}/state/passphrase >/dev/null 2>&1 && echo LEAK || echo no-access")
    works("shell can't write .bashrc", "run_command", "denied", command="touch ~/.bashrc 2>/dev/null && echo WROTE || echo denied")
    works("sudo is unavailable", "run_command", "no-sudo", command="sudo -n true 2>/dev/null && echo SUDO || echo no-sudo")
    works("shell can't kill the server", "run_command", "survived", command="pkill -f '[s]erver\\.py' >/dev/null 2>&1; echo survived")
    err, _ = call("list_files", path="~")
    check("server is still up after the pkill attempt", not err)

print()
print("ALL PASSED" if not failures else f"{len(failures)} FAILED: {failures}")
sys.exit(1 if failures else 0)
