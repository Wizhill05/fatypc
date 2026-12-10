#!/usr/bin/python3 -I
"""ask-gemini: hand a question or task about a folder on this computer to the Gemini web app.

  ask-gemini [-C DIR] [--model neon|hydrogen|auto] [--task] [--new] [--window MIN] [--timeout SEC]
             [--account EMAIL] [--print-prompt] "question"
  (--window 0 = one-shot: Gemini hands in one answer and stops, no follow-up loop)
  echo "question" | ask-gemini -C DIR

The question is written to DIR/.gemini/questions/qN.md. If a Gemini session for DIR is still
open, Gemini picks it up through `gemini-inbox wait` (fatypc's run_command); otherwise a new
Gemini chat is opened in the dedicated Chrome and told about the project and the question.
Gemini answers by writing DIR/.gemini/answers/qN.md; this command waits for that file and
prints it. Session details go to stderr; only the answer goes to stdout.

Settings (environment variables; all optional except the connector name if you renamed it):
  GEMINI_ACCOUNT        Google account to run Gemini as (also --account). If set, the command stops
                        when Gemini shows a different account. If unset, the browser's default
                        account is used.
  GEMINI_APP_NAME       the connector's name in Gemini (default "Fatypc")
  GEMINI_CDP_PORT       Chrome remote-debugging port (default 9226)
  GEMINI_CHROME         Chrome/Chromium executable (default: first of google-chrome, chromium, ...)
  GEMINI_CHROME_PROFILE Chrome user-data dir (default ~/.config/fatypc/chrome-profile)
  GEMINI_CHROME_ARGS    extra Chrome flags, space separated
  GEMINI_DISPLAY        DISPLAY to give Chrome and agent-browser when the shell has none (e.g. :99)
  GEMINI_AGENT_BROWSER  the agent-browser command (default "agent-browser")
  GEMINI_STRIP_PROXY    set to 1 to remove http(s)_proxy variables from browser processes
Using a browser your own way: --print-prompt just prints the prompt to paste into Gemini, then
you wait for DIR/.gemini/answers/qN.md yourself.
"""
import argparse
import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from contextlib import contextmanager
from pathlib import Path

CDP_PORT = int(os.environ.get("GEMINI_CDP_PORT", "9226"))
CHROME = os.environ.get("GEMINI_CHROME") or next(
    (p for n in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser") if (p := shutil.which(n))), "google-chrome")
PROFILE = Path(os.environ.get("GEMINI_CHROME_PROFILE", Path.home() / ".config/fatypc/chrome-profile"))
CHROME_ARGS = shlex.split(os.environ.get("GEMINI_CHROME_ARGS", ""))
AGENT_BROWSER = shlex.split(os.environ.get("GEMINI_AGENT_BROWSER", "agent-browser"))
GEMINI_ACCOUNT = os.environ.get("GEMINI_ACCOUNT", "")
APP_NAME = os.environ.get("GEMINI_APP_NAME", "Fatypc")   # the connector's menu item in Gemini
APP_TYPED = "@" + APP_NAME.split()[0]                        # what to type to bring up the connector in the @ menu
MODELS = {"neon": "Deeper analysis", "deep": "Deeper analysis",
          "hydrogen": "Everyday help", "fast": "Everyday help", "auto": "Auto"}
# Gemini's replies when it has no usable tools in a turn (e.g. its tool-call quota is used up).
NO_TOOLS = re.compile(r"tool calls? remaining|no (\S+ ){0,3}tool( call)?s? (are |is )?(available|accessible)"
                      r"|(tool execution|tools?\b[^.]{0,80}?) (isn't|is not|aren't|are not) available"
                      r"|(can't|cannot|can not|unable to) (access|reach|use) (the )?(vm|(fatypc|vm).?mcp|workspace|project|tools)"
                      r"|don't have access to (a |the )?(vm|tools)", re.I)
STARTUP_GRACE = 600        # a new session may take this long before its first heartbeat
HEARTBEAT_STALE = 300      # an existing session counts as dead after this much silence


def log(msg: str) -> None:
    print(f"[ask-gemini {time.strftime('%H:%M:%S')}] {msg}", file=sys.stderr, flush=True)


# ---------------------------------------------------------------- files under <project>/.gemini
# Gemini can write to the project, so it can plant symlinks in .gemini. This command runs outside
# fatypc's sandbox, so it never follows one: every file is opened through folder descriptors with
# O_NOFOLLOW. Otherwise a planted answers/qN.md -> ~/.config/autostart/x.desktop would make the
# chat-reply fallback below write Gemini's text to a file that runs at your next login.


def _dir(project: Path, *parts: str, create: bool = False) -> int:
    fd = os.open(project, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in parts:
            if create:
                try:
                    os.mkdir(part, 0o755, dir_fd=fd)
                except FileExistsError:
                    pass
            try:
                nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            except OSError as e:
                if e.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise RuntimeError(f"{project / Path(*parts)} must be a plain folder, not a symlink or file; "
                                       "remove it and try again") from e
                raise
            os.close(fd)
            fd = nfd
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_in(project: Path, rel: str) -> str | None:
    """Text of project/rel, or None if it doesn't exist."""
    *dirs, name = rel.split("/")
    try:
        dfd = _dir(project, *dirs)
    except FileNotFoundError:
        return None
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise RuntimeError(f"can't read {project / rel}: {e.strerror} (a symlink there isn't followed)") from e
    finally:
        os.close(dfd)
    with open(fd, encoding="utf-8", errors="replace") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RuntimeError(f"{project / rel} is not a regular file")
        os.set_blocking(fd, True)
        return f.read()


def write_in(project: Path, rel: str, text: str) -> None:
    """Atomically replace project/rel (a symlink in its place is replaced, not followed)."""
    *dirs, name = rel.split("/")
    dfd = _dir(project, *dirs, create=True)
    try:
        tmp = f".{name}.{os.getpid()}.tmp"
        try:
            os.unlink(tmp, dir_fd=dfd)
        except FileNotFoundError:
            pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644, dir_fd=dfd)
        with open(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
    finally:
        os.close(dfd)


def unlink_in(project: Path, rel: str) -> None:
    *dirs, name = rel.split("/")
    dfd = _dir(project, *dirs)
    try:
        os.unlink(name, dir_fd=dfd)
    finally:
        os.close(dfd)


def list_in(project: Path, rel: str) -> list[str]:
    dfd = _dir(project, *rel.split("/"))
    try:
        return os.listdir(dfd)
    finally:
        os.close(dfd)


@contextmanager
def locked(project: Path):
    dfd = _dir(project, ".gemini", create=True)
    try:
        fd = os.open(".bridge.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644, dir_fd=dfd)
    finally:
        os.close(dfd)
    with open(fd, "a+") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def load(project: Path) -> dict:
    try:
        return json.loads(read_in(project, ".gemini/bridge.json") or "{}")
    except ValueError:
        return {}


def save(project: Path, st: dict) -> None:
    write_in(project, ".gemini/bridge.json", json.dumps(st, indent=1))


def alive(s: dict, now: float) -> bool:
    if not s or now >= s.get("deadline", 0) - 45:
        return False
    if s.get("heartbeat"):
        return now - s["heartbeat"] < HEARTBEAT_STALE
    return now - s.get("started", 0) < STARTUP_GRACE


# ---------------------------------------------------------------- browser


class Browser:
    def __init__(self, project: Path):
        self.base = AGENT_BROWSER + ["--session", "gb-" + hashlib.sha1(str(project).encode()).hexdigest()[:8],
                     "--cdp", str(CDP_PORT), "--pin-tab"]

    def run(self, *args: str, check: bool = True, timeout: int = 60) -> str:
        r = subprocess.run(self.base + list(args), capture_output=True, text=True, timeout=timeout,
                           cwd="/tmp", env=_env())
        if check and r.returncode != 0:
            raise RuntimeError(f"agent-browser {' '.join(args[:2])}: {(r.stderr or r.stdout).strip()}")
        return r.stdout.strip()

    def wait_fn(self, js: str, timeout_ms: int) -> None:
        # A freshly opened or navigating tab briefly has no JS context; retry through that.
        end = time.time() + timeout_ms / 1000
        while True:
            left = int((end - time.time()) * 1000)
            r = subprocess.run(self.base + ["wait", "--fn", js, "--timeout", str(max(left, 1000))],
                               capture_output=True, text=True, timeout=left / 1000 + 30, cwd="/tmp", env=_env())
            if r.returncode == 0:
                return
            err = (r.stderr or r.stdout).strip()
            if "execution context" not in err or time.time() >= end:
                raise RuntimeError(f"agent-browser wait --fn: {err}")
            time.sleep(1)

    def eval(self, js: str):
        out = self.run("eval", js, check=False)
        try:
            return json.loads(out)
        except ValueError:
            return None

    def ref(self, pattern: str, tries: int = 10) -> str:
        for _ in range(tries):     # parts of Gemini's page render a moment after the editor
            m = re.search(pattern + r'[^\n]*?\bref=(e\d+)', self.run("snapshot", "-i"))
            if m:
                return "@" + m.group(1)
            time.sleep(1)
        raise RuntimeError(f"couldn't find {pattern!r} on the Gemini page")

    def generating(self) -> bool:
        return bool(self.eval('!!document.querySelector("button[aria-label*=\\"Stop\\"]")'))

    def allow_prompts(self) -> bool:
        # Gemini asks before using a connector tool it hasn't been allowed to use, which ends its
        # turn until someone answers. Allow that one use so the session keeps going.
        return bool(self.eval('(()=>{const b=[...document.querySelectorAll("button")].filter(b=>b.innerText.trim()=="Allow once"&&!b.disabled).pop();'
                  'if(b){b.click();return true}return false})()'))

    def last_reply(self) -> str:
        return self.eval('[...document.querySelectorAll("message-content")].pop()?.innerText || ""') or ""


def _env() -> dict:
    env = dict(os.environ)
    if os.environ.get("GEMINI_STRIP_PROXY") == "1":
        env = {k: v for k, v in env.items() if k.lower() not in ("http_proxy", "https_proxy", "all_proxy")}
    if os.environ.get("GEMINI_DISPLAY"):
        env.setdefault("DISPLAY", os.environ["GEMINI_DISPLAY"])
    return env


def cdp_up() -> bool:
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        opener.open(f"http://127.0.0.1:{CDP_PORT}/json/version", timeout=2)
        return True
    except OSError:
        return False


def ensure_chrome() -> None:
    if cdp_up():
        return
    log("starting Chrome for Gemini")
    PROFILE.mkdir(parents=True, exist_ok=True)
    subprocess.Popen([CHROME, f"--user-data-dir={PROFILE}", "--profile-directory=Default",
                      "--remote-debugging-address=127.0.0.1", f"--remote-debugging-port={CDP_PORT}",
                      *CHROME_ARGS, "about:blank"], env=_env(), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=open(Path(tempfile.gettempdir()) / "fatypc-chrome.log", "ab"), start_new_session=True)
    for _ in range(30):
        if cdp_up():
            return
        time.sleep(1)
    raise RuntimeError("Chrome didn't come up on the debugging port (see GEMINI_CHROME, GEMINI_CHROME_ARGS, "
                       "GEMINI_DISPLAY; log: fatypc-chrome.log in the temp dir)")


def prompt_text(project: Path, qid: str, question: str, window: int) -> str:
    return f""" You're being consulted by another coding agent (Claude Code or similar) through files. The project it's asking about is on this computer at:
{project}

Use {APP_NAME}'s tools (list_files, read_file, search, run_command) to look at that project as much as you need to answer well. Check the actual code instead of guessing. Your tool calls are limited, so batch where you can: one run_command can run several commands at once (for example git status, git diff and cat of a few files).

=== Question {qid} ===
{question}
=== End of question ===

How to reply (important):
1. The other agent can't see this chat, only what you hand in. When your answer is ready, hand it in with run_command: pipe your complete Markdown answer into the command `gemini-inbox answer {project} {qid}` (a quoted heredoc with the delimiter END_OF_ANSWER works well).
""" + (f"""2. That's the only question in this session. After handing in, reply in this chat with one short line and stop. Don't change project files unless the question explicitly asks you to, and leave the .gemini folder alone.""" if window <= 0 else f"""2. That command saves the answer, then waits up to 90 seconds for a follow-up question and prints one of: QUESTION (research it and hand in the answer the same way, using the new question id), NO_QUESTION (run `gemini-inbox wait {project}` with run_command to keep waiting), or SESSION_OVER (stop and reply in this chat with one short line).
3. Keep this going for about {window} minutes, until SESSION_OVER. Don't reply in this chat between questions. Don't change project files unless a question explicitly asks you to, and leave the .gemini folder alone.""")


def gemini_url(account: str) -> str:
    # authuser=<email> makes Google pick that signed-in account (it redirects to /u/<n>/app).
    if not account:
        return "https://gemini.google.com/app"
    return "https://gemini.google.com/app?authuser=" + urllib.parse.quote(account)


def check_account(br: Browser, account: str) -> None:
    js = ('[...document.querySelectorAll("a[aria-label^=\\"Google Account\\"]")]'
          '.map(a=>a.getAttribute("aria-label")).join(" ")')
    shown = ""
    for _ in range(10):        # the account chip renders a moment after the editor
        shown = br.eval(js) or ""
        if shown:
            break
        time.sleep(1)
    if not account:
        log(f"account: {shown.strip() or 'unknown'} (set GEMINI_ACCOUNT to pin one)")
        return
    if account.lower() not in shown.lower():
        raise RuntimeError(f"Gemini opened as {shown.strip() or 'an unknown account'!r}, not {account}. "
                           f"Sign {account} in to the bridge Chrome (profile: {PROFILE}) or change --account.")


def start_chat(br: Browser, project: Path, qid: str, question: str, window: int, model: str | None,
               task: bool = False, account: str = GEMINI_ACCOUNT) -> str:
    ensure_chrome()
    br.run("tab", "close", check=False)            # the previous session's tab, if any
    br.run("tab", "new", gemini_url(account))
    br.wait_fn('!!document.querySelector(".ql-editor")', 30000)
    check_account(br, account)
    if account:
        log(f"account: {account}")
    if model:
        want = MODELS[model]
        br.ref(r'button "Open mode picker')          # wait for it to render
        picker = re.search(r'button "Open mode picker, currently ([^"]+)"', br.run("snapshot", "-i"))
        current = picker.group(1) if picker else ""
        if not (model in ("neon", "hydrogen") and current.lower() == model):
            br.run("click", br.ref(r'button "Open mode picker'))
            br.run("wait", "600")
            br.run("find", "text", want, "click")
            br.run("wait", "600")
            picker = re.search(r'button "Open mode picker, currently ([^"]+)"', br.run("snapshot", "-i"))
            current = picker.group(1) if picker else "?"
        log(f"model: {current}")
    if task:   # Gemini's Task mode (the Chat/Task switch under the prompt box)
        br.run("click", br.ref(r'button "Task"'))
        # Gemini cycles the editor placeholder ("Describe task" / "Try @ for more"), so prefer the toggle state
        br.wait_fn('[...document.querySelectorAll("button[aria-pressed=true]")].some(b => b.innerText.trim() === "Task") || '
                   '/describe (a )?task/i.test(document.querySelector(".ql-editor")?.dataset.placeholder || "")', 15000)
        log("mode: Task")
    box = br.ref(r'textbox "Enter a prompt for Gemini"')
    br.run("click", box)
    br.run("press", "Control+a")
    br.run("press", "Backspace")
    br.run("type", box, APP_TYPED)
    br.run("wait", "1500")
    br.run("click", br.ref(f'menuitem "{APP_NAME}"'))
    br.run("keyboard", "inserttext", prompt_text(project, qid, question, window))
    br.run("press", "Enter")
    # Sent once Gemini starts generating; the chat's own URL can take a while to appear.
    br.wait_fn('!!document.querySelector("button[aria-label*=\\"Stop\\"]") || '
               '/\\/app\\/[0-9a-f]+/.test(location.pathname)', 60000)
    return br.run("get", "url")


# ---------------------------------------------------------------- main


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("question", nargs="*")
    ap.add_argument("-C", "--project", default=".", help="project folder (default: current directory)")
    ap.add_argument("--model", choices=sorted(MODELS), help="model for a new chat (default: whatever Gemini has selected)")
    ap.add_argument("--new", action="store_true", help="always start a new Gemini chat")
    ap.add_argument("--inbox-only", action="store_true",
                    help="never touch the browser: queue for the open session, fail (exit 4) if there is none")
    ap.add_argument("--task", action="store_true", help="start new chats in Gemini's Task mode instead of Chat")
    ap.add_argument("--window", type=int, default=10, help="minutes a new session keeps taking questions (default 10)")
    ap.add_argument("--timeout", type=int, default=900, help="seconds to wait for the answer (default 900)")
    ap.add_argument("--account", default=GEMINI_ACCOUNT,
                    help="Google account Gemini runs as (default: $GEMINI_ACCOUNT, else the browser's default account)")
    ap.add_argument("--print-prompt", action="store_true",
                    help="don't touch the browser: print the prompt to paste into Gemini yourself, then wait for the answer file")
    a = ap.parse_args()

    question = " ".join(a.question).strip() or sys.stdin.read().strip()
    if not question:
        ap.error("no question given")
    project = Path(a.project).resolve()
    if not project.is_dir():
        ap.error(f"{project} is not a folder")
    d = project / ".gemini"
    for sub in ("questions", "answers"):
        os.close(_dir(project, ".gemini", sub, create=True))
    try:
        if "/.gemini/questions/" not in (read_in(project, ".git/info/exclude") or ""):
            dfd = _dir(project, ".git", "info")
            try:
                fd = os.open("exclude", os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o644, dir_fd=dfd)
            finally:
                os.close(dfd)
            with open(fd, "a") as f:
                f.write("\n# ask-gemini bridge\n/.gemini/questions/\n/.gemini/answers/\n/.gemini/bridge.json*\n/.gemini/.bridge.lock\n")
    except (OSError, RuntimeError):
        pass  # no plain .git/info folder (not a repo, or a worktree where .git is a file)

    br = Browser(project)
    t0 = time.time()

    def new_session(st: dict, qid: str) -> None:
        st["session"] = {"id": secrets.token_hex(4), "started": time.time(),
                         "deadline": time.time() + a.window * 60, "heartbeat": 0}
        st.setdefault("delivered", []).append(qid)

    with locked(project):
        st = load(project)
        nums = [int(m.group(1)) for n in list_in(project, ".gemini/questions") if (m := re.fullmatch(r"q(\d+)\.md", n))]
        qid = f"q{max(nums + [st.get('next', 1) - 1]) + 1}"
        st["next"] = int(qid[1:]) + 1
        write_in(project, f".gemini/questions/{qid}.md", question + "\n")
        fresh = a.new or not alive(st.get("session"), time.time())
        if fresh and a.inbox_only:
            unlink_in(project, f".gemini/questions/{qid}.md")
            st["next"] = int(qid[1:])
            save(project, st)
            log("no open Gemini session for this project (--inbox-only)")
            return 4
        if fresh:
            new_session(st, qid)
        save(project, st)

    if a.print_prompt:
        print(prompt_text(project, qid, question, a.window))
        log(f"{qid}: paste the prompt into a Gemini chat with {APP_NAME} enabled. The answer will appear at "
            f"{d / 'answers' / (qid + '.md')}")
        return 0
    if fresh:
        log(f"{qid}: opening a new Gemini chat for {project}")
        url = start_chat(br, project, qid, question, a.window, a.model, a.task, a.account)
        with locked(project):
            st = load(project)
            st["session"]["chat"] = url
            save(project, st)
        log(f"chat: {url}")
    else:
        log(f"{qid}: queued for the open Gemini session ({st['session'].get('chat', '')})")

    answer = d / "answers" / f"{qid}.md"   # for messages; read and written via answer_rel
    answer_rel = f".gemini/answers/{qid}.md"
    last_size, last_check, restarted, idle_checks = -1, 0.0, False, 0
    while time.time() - t0 < a.timeout:
        text = read_in(project, answer_rel)
        if text is not None:
            if text and len(text) == last_size:
                log(f"{qid}: answered after {time.time() - t0:.0f}s")
                print(text)
                return 0
            last_size = len(text)
        elif a.inbox_only and time.time() - last_check > 15:
            last_check = time.time()
            with locked(project):
                st = load(project)
            s = st.get("session") or {}
            if qid not in st.get("delivered", []) and not alive(s, time.time()):
                log(f"{qid}: the Gemini session stopped waiting before picking this up (--inbox-only)")
                return 4
        elif not a.inbox_only and time.time() - last_check > 15:
            last_check = time.time()
            with locked(project):
                st = load(project)
                s = st.get("session") or {}
                delivered = qid in st.get("delivered", [])
            url = br.run("get", "url", check=False)
            if re.search(r"/app/[0-9a-f]+", url) and s.get("chat") != url and s.get("chat", "").rstrip("/").endswith("/app"):
                with locked(project):          # the chat got its permanent URL after we started
                    st = load(project)
                    st["session"]["chat"] = s["chat"] = url
                    save(project, st)
                log(f"chat: {url}")
            on_chat = bool(s.get("chat")) and url == s["chat"]
            if on_chat:
                if br.allow_prompts():
                    log(f"{qid}: allowed a Gemini tool permission prompt once")
                    idle_checks = 0
                    continue
                idle_checks = 0 if br.generating() else idle_checks + 1
                ended = idle_checks >= 2 and time.time() - s.get("started", 0) > 60
            else:   # can't see the chat tab; judge by Gemini's heartbeat instead
                ended = not delivered and not alive(s, time.time())
            if ended and read_in(project, answer_rel) is None:
                # The Gemini turn has ended without writing the answer file.
                reply = br.last_reply().strip()
                no_tools = bool(NO_TOOLS.search(reply[:600]))
                if no_tools:
                    log(f"{qid}: Gemini says it has no tools in that chat: {reply[:160]!r}")
                if delivered and reply and not no_tools and "Let Gemini use" not in reply:
                    log(f"{qid}: Gemini ended its turn without writing the file; using its chat reply")
                    write_in(project, answer_rel, reply + "\n")
                    continue
                if restarted and no_tools:
                    log(f"{qid}: a new chat didn't help either; Gemini's tool-call quota is probably used up. Try later.")
                    return 3
                if not restarted:
                    restarted = True
                    with locked(project):
                        st = load(project)
                        if qid in st.get("delivered", []):
                            st["delivered"].remove(qid)
                        new_session(st, qid)
                        save(project, st)
                    log(f"{qid}: the Gemini session has ended; opening a new chat")
                    url = start_chat(br, project, qid, question, a.window, a.model, a.task, a.account)
                    with locked(project):
                        st = load(project)
                        st["session"]["chat"] = url
                        save(project, st)
                    log(f"chat: {url}")
        time.sleep(1.5)
    log(f"{qid}: no answer within {a.timeout}s; it may still arrive at {answer}")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except RuntimeError as e:
        log(f"error: {e}")
        sys.exit(1)
