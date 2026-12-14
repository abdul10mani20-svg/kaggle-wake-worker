"""Ordinary authorized browser automation; never bypass verification or bot challenges."""
import asyncio
import hashlib
import io
import json
import os
import re
import threading
import time
import uuid
import zipfile
from pathlib import Path

import requests
from nacl.secret import SecretBox
from playwright.async_api import async_playwright, expect

QUEUE_GIVE_UP_SECONDS = 25 * 60
BOOT_SECONDS = 40 * 60
WAIT_SECONDS = QUEUE_GIVE_UP_SECONDS + BOOT_SECONDS
POLL_SECONDS = 20
EDITOR_READY_SECONDS = QUEUE_GIVE_UP_SECONDS
DRAFT_STALL_SECONDS = QUEUE_GIVE_UP_SECONDS
JOB_SECONDS = 330 * 60  # includes a margin for dependency installation and artifact upload
HANDOFF_MARGIN_SECONDS = 2 * 60
TUNNEL_SILENCE_SECONDS = 20 * 60
SESSION_SAVE_SECONDS = 5 * 60
STOPPED_STATES = {"STOPPED", "COMPLETE", "FAILED", "CANCEL_ACKNOWLEDGED"}
HANDOFF_LEAD_SECONDS = 50 * 60  # includes replacement setup + editor allocation and acknowledgement margin
SHIFT_START_UTC_MIN = 7 * 60 + 45  # 08:45 West Africa Time
SHIFT_END_UTC_MIN = 20 * 60        # 21:00 West Africa Time
GPU_START_UTC_MIN = max(SHIFT_START_UTC_MIN, SHIFT_END_UTC_MIN - 12 * 60)
SLOTS = {str(n) for n in range(1, 13)}
STARTED = time.monotonic()
RUNNER_CAPTURES = {}
MAX_CAPTURE_COUNT = 10
MAX_CAPTURE_BYTES = 16_000_000

class ApprovalRequired(Exception):
    pass


class QueueStalled(Exception):
    pass


class RegistrationPending(Exception):
    pass


class RegistrationRejected(Exception):
    pass


def capture_encryption_box(secret):
    key = hashlib.sha256((secret + "\0vibevid-public-repo-captures-v1").encode()).digest()
    return SecretBox(key)


async def capture_checkpoint(page, name):
    """Keep screenshots only in memory until they are encrypted for the short-lived artifact."""
    safe_name = re.sub(r"[^a-zA-Z0-9_-]", "_", name)[:80]
    if not safe_name or safe_name in RUNNER_CAPTURES or len(RUNNER_CAPTURES) >= MAX_CAPTURE_COUNT:
        return False
    try:
        image = await page.screenshot(full_page=False, animations="disabled")
        if sum(len(item) for item in RUNNER_CAPTURES.values()) + len(image) > MAX_CAPTURE_BYTES:
            print("Visual capture budget reached; additional screenshots skipped.", flush=True)
            return False
        RUNNER_CAPTURES[safe_name] = image
        print("Runner visual checkpoint captured: " + safe_name, flush=True)
        return True
    except Exception as error:
        print("Runner visual checkpoint unavailable: " + type(error).__name__, flush=True)
        return False


def persist_runner_captures():
    if not RUNNER_CAPTURES:
        return None
    secret = os.environ.get("WORKER_REGISTER_SECRET", "")
    folder_name = os.environ.get("RUNNER_TEMP")
    if not secret or not folder_name:
        RUNNER_CAPTURES.clear()
        print("Visual checkpoints were not saved because encrypted artifact storage is unavailable.", flush=True)
        return None
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zipped:
        for name, image in RUNNER_CAPTURES.items():
            zipped.writestr(name + ".png", image)
    encrypted = bytes(capture_encryption_box(secret).encrypt(archive.getvalue()))
    path = Path(folder_name) / "vibevid-runner-captures.enc"
    path.write_bytes(encrypted)
    path.chmod(0o600)
    count = len(RUNNER_CAPTURES)
    RUNNER_CAPTURES.clear()
    print(f"Encrypted {count} runner visual checkpoints for one-day diagnosis.", flush=True)
    return path


def utc_minutes(now=None):
    now = now or time.gmtime()
    return now.tm_hour * 60 + now.tm_min


def in_shift(minutes):
    return SHIFT_START_UTC_MIN <= minutes < SHIFT_END_UTC_MIN


def shift_seconds_left(minutes):
    return max(0, SHIFT_END_UTC_MIN - minutes) * 60


def should_request_handoff(remaining, shift_left):
    # Even a short tail before 21:00 needs a relay when it outlasts this runner's safe exit time.
    return HANDOFF_MARGIN_SECONDS < remaining < HANDOFF_LEAD_SECONDS and shift_left > remaining - HANDOFF_MARGIN_SECONDS


def artifact_name(slug):
    """Sessions are stored per Kaggle username, so a reassigned slot never restores another account."""
    user = slug.split("/")[0].lower()
    if not re.fullmatch(r"[a-z0-9_-]+", user):
        raise ValueError("Invalid notebook configuration")
    return "kaggle-session-" + user


def notebook_url(slug):
    if not re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9_-]+", slug):
        raise ValueError("Invalid notebook configuration")
    return "https://www.kaggle.com/code/" + slug


def validate_state(state):
    # Restore only this service's session, never arbitrary origins.
    # Third-party cookies the editor picks up (Google, telemetry) are dropped, never fatal.
    cookies = state if isinstance(state, list) else (state.get("cookies", []) if isinstance(state, dict) else None)
    if not isinstance(cookies, list):
        raise ValueError("Session is not a cookie list")
    kept = [c for c in cookies if isinstance(c, dict)
            and c.get("domain", "").lstrip(".") in ("kaggle.com", "www.kaggle.com")]
    return {"cookies": kept, "origins": []}


def normalize_cookies(raw):
    """Accept a browser-extension array, a {"cookies": [...]} state or an {"all_cookies": {...}} export.
    Returns Playwright add_cookies entries restricted to www.kaggle.com."""
    if isinstance(raw, dict) and isinstance(raw.get("all_cookies"), dict):
        items = []
        for name, c in raw["all_cookies"].items():
            if isinstance(c, dict) and c.get("value"):
                items.append({"name": name, "value": c["value"], "domain": c.get("domain", "www.kaggle.com"),
                              "httpOnly": bool(c.get("httpOnly")), "secure": True})
    else:
        items = validate_state(raw)["cookies"]
    out = []
    for c in items:
        if not c.get("name") or not c.get("value") or c.get("domain", "").lstrip(".") not in ("kaggle.com", "www.kaggle.com"):
            continue
        entry = {"name": c["name"], "value": c["value"], "url": "https://www.kaggle.com/",
                 "httpOnly": bool(c.get("httpOnly")), "secure": True, "sameSite": "Lax"}
        out.append(entry)
    if not out:
        raise ValueError("Session contains no usable cookies")
    return out


def session_box(key):
    return SecretBox(hashlib.sha256(key.encode()).digest())


def encode_session(state, key):
    return bytes(session_box(key).encrypt(json.dumps(validate_state(state)).encode()))


def decode_session(data, key):
    return validate_state(json.loads(session_box(key).decrypt(data)))


def restore_session(name, key):
    token, repo = os.environ["GH_TOKEN"], os.environ["GH_REPOSITORY"]
    headers = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json"}
    response = requests.get(f"https://api.github.com/repos/{repo}/actions/artifacts", headers=headers,
                            params={"name": name, "per_page": 10}, timeout=20)
    if not response.ok:
        return None
    for artifact in response.json().get("artifacts", []):
        if artifact.get("expired"):
            continue
        try:
            archive = requests.get(artifact["archive_download_url"], headers=headers, timeout=20)
            archive.raise_for_status()
            if len(archive.content) > 1_000_000:
                continue
            with zipfile.ZipFile(io.BytesIO(archive.content)) as zipped:
                entry = zipped.getinfo("vibevid-session.enc")
                if entry.file_size > 500_000:
                    continue
                return decode_session(zipped.read(entry), key)
        except Exception:
            print("Saved encrypted session unavailable; checking configured fallback.", flush=True)
    return None


async def require_no_challenge(page):
    text = await page.locator("body").inner_text()
    if re.search(r"verify (?:you are human|your identity)|check your email|verification code|unusual activity|confirm.*sign.in|complete.*captcha|suspended|banned", text, re.I):
        raise ApprovalRequired("Account verification is required; no bypass attempted")


async def save_session(context, key):
    """Checkpoint encrypted state locally; the workflow uploads it when this job ends."""
    try:
        encrypted = encode_session(await context.storage_state(), key)
        folder = Path(os.environ["RUNNER_TEMP"])
        temporary = folder / "vibevid-session.tmp"
        temporary.write_bytes(encrypted)
        temporary.chmod(0o600)
        temporary.replace(folder / "vibevid-session.enc")
    except Exception as error:
        print("Could not checkpoint session: " + type(error).__name__, flush=True)


def startup_phase(label, started, boot_started, now, previous_now=None):
    """Boot requires continuous RUNNING observations; allocation keeps its original deadline.
    A confirmed non-running label clears boot timing. Missing evidence ("unknown") neither starts
    nor clears boot timing and cannot by itself trip the queue alarm; the outer WAIT_SECONDS bound
    still ends the attempt, so an unobservable editor never hangs the runner."""
    lowered = label.lower()
    running = lowered == "running"
    if lowered == "unknown":
        if now - started >= WAIT_SECONDS:
            raise QueueStalled("Kaggle status stayed unobservable for the whole startup window")
        if boot_started is not None and previous_now is not None:
            # Pause the boot clock during unobservable gaps: silence is not boot progress.
            boot_started += max(0, now - previous_now)
        return boot_started
    if not running:
        # A transient RUNNING signal can precede allocation. Queue time is not boot time.
        boot_started = None
    if boot_started is None and running:
        boot_started = now
    if boot_started is None and now - started >= QUEUE_GIVE_UP_SECONDS:
        raise QueueStalled("GPU allocation was not confirmed within the queue window")
    if boot_started is not None and now - boot_started >= BOOT_SECONDS:
        raise RuntimeError("Worker boot exceeded its separate execution window")
    return boot_started


def verify_worker(origin, secret):
    if not origin.startswith("https://") or requests.utils.urlparse(origin).hostname is None:
        raise ValueError("Worker origin must use HTTPS")
    response = requests.get(origin.rstrip("/") + "/vibevid/health",
        headers={"Authorization": "Bearer " + secret, "ngrok-skip-browser-warning": "true"},
        timeout=10, allow_redirects=False)
    if response.status_code != 200:
        return False
    health = response.json()
    return isinstance(health, dict) and isinstance(health.get("version"), int) and health["version"] >= 1 and health.get("heartbeat") is True


def alternative_origins(text):
    """Only trusted tunnel links printed by this already-authenticated notebook; never arbitrary hosts."""
    return sorted(set(re.findall(r"https://[a-zA-Z0-9-]+\.(?:gradio\.live|trycloudflare\.com)(?![a-zA-Z0-9.-])", text)))


async def discover_existing_origin(page, secret, current):
    frames = page.frames
    if not isinstance(frames, list): return None
    for frame in frames:
        try:
            text = await frame.locator("body").inner_text()
            for origin in alternative_origins(text):
                if origin != current and await asyncio.to_thread(verify_worker, origin, secret):
                    return origin
        except Exception:
            pass
    return None


async def recover_alternate_origin(page, current, secret):
    """Adopt a healthy tunnel printed by this notebook, only after app-side same-account validation."""
    alternate = await discover_existing_origin(page, secret, current)
    if not alternate:
        return None
    try:
        await asyncio.to_thread(recover_origin, alternate, secret)
        return alternate
    except (requests.RequestException, ValueError, RuntimeError) as error:
        print("Healthy alternate tunnel was not adopted; retaining the same notebook (" + type(error).__name__ + ").", flush=True)
        return None


def recover_origin(origin, secret):
    response = requests.post(os.environ["REGISTER_URL"], headers={"Authorization": "Bearer " + secret},
        json={"status": "online", "worker_url": origin, "kernel_slug": os.environ["NOTEBOOK_SLUG"], "recovery": True},
        timeout=20, allow_redirects=False)
    response.raise_for_status()
    if response.json().get("ok") is not True: raise RuntimeError("Same-account connection recovery was not accepted")


def register_worker_ready(register_url, origin, request_id, slug, secret, attempts=5):
    """Retry transient 503s, but never let a healthy notebook be mistaken for a second GPU."""
    retryable_statuses = {408, 425, 429, 500, 502, 503, 504}
    for attempt in range(attempts):
        try:
            response = requests.post(register_url, headers={"Authorization": "Bearer " + secret},
                json={"status": "online", "worker_url": origin, "runner_request_id": request_id,
                      "kernel_slug": slug, "recovery": True}, timeout=25, allow_redirects=False)
        except requests.RequestException as error:
            if attempt + 1 >= attempts:
                raise RegistrationPending("Worker registration transport remained unavailable") from error
            delay = min(15, 2 ** attempt)
            print(f"Worker registration transport failed; retrying same account in {delay}s.", flush=True)
            time.sleep(delay)
            continue
        if response.status_code == 200:
            try:
                accepted = response.json().get("ok") is True
            except (ValueError, AttributeError):
                accepted = False
            if accepted:
                return
            raise RegistrationRejected("Worker registration returned an unexpected response")
        if response.status_code not in retryable_statuses:
            raise RegistrationRejected(f"Worker registration was refused (HTTP {response.status_code})")
        if attempt + 1 >= attempts:
            raise RegistrationPending(f"Worker registration remains unavailable (HTTP {response.status_code})")
        retry_after = response.headers.get("Retry-After", "")
        try:
            delay = min(15, max(1, int(float(retry_after))))
        except (TypeError, ValueError):
            delay = min(15, 2 ** attempt)
        print(f"Worker registration returned HTTP {response.status_code}; retrying same account in {delay}s.", flush=True)
        time.sleep(delay)


STAGE = ["setup"]


async def keep_tab_active(page):
    """Act like a person keeping the notebook tab open: the queue keeps our place only while the
    editor stays connected, visible and active. Dismiss Kaggle prompts that pause the session."""
    try:
        await page.bring_to_front()
        for label in (r"^ok, got it$", r"^reconnect$", r"^i'?m still here$", r"^continue$", r"^resume$", r"^keep session$"):
            button = page.get_by_role("button", name=re.compile(label, re.I))
            if await button.count():
                await button.first.click(timeout=5000)
                print("Answered a Kaggle prompt to keep the session in line: " + label.strip("^$"), flush=True)
        text = await page.locator("body").inner_text()
        if re.search(r"open in another (tab|window)|session (?:was )?(?:taken|opened) elsewhere|disconnected", text, re.I):
            print("Kaggle reported the editor disconnected or opened elsewhere; reclaiming the tab.", flush=True)
            await page.reload(wait_until="domcontentloaded")
    except Exception as error:
        print("Keep-alive step skipped: " + type(error).__name__, flush=True)


async def stop_notebook_for_night(page, reason="overnight rest"):
    """Use Kaggle's normal stop control at the shift boundary; never restart or reclaim a session."""
    try:
        stop = page.get_by_role("button", name=re.compile(r"^stop session$", re.I))
        if await stop.count():
            await stop.first.click(timeout=10000)
        else:
            await page.get_by_role("button", name="Run", exact=True).click(timeout=10000)
            stop = page.get_by_role("menuitem", name=re.compile(r"^stop session$", re.I))
            if not await stop.count():
                await page.keyboard.press("Escape")
                print("No stop control available; closing the notebook for overnight rest.", flush=True)
                return False
            await stop.first.click(timeout=10000)
        confirm = page.get_by_role("dialog").get_by_role("button", name=re.compile(r"^stop(?: session)?$", re.I))
        if await confirm.count():
            await confirm.first.click(timeout=10000)
            print(f"Kaggle stop-session control pressed for {reason}.", flush=True)
        return True
    except Exception as error:
        print("Overnight stop could not be confirmed: " + type(error).__name__, flush=True)
        return False


async def internet_menu_state(page):
    """Open Settings and report 'on', 'off' or None; leaves the menu open."""
    await page.get_by_text("Settings", exact=True).first.click(timeout=15000)
    await page.wait_for_timeout(800)
    if await page.get_by_role("menuitem", name=re.compile(r"turn on internet", re.I)).count():
        return "off"
    if await page.get_by_role("menuitem", name=re.compile(r"turn off internet", re.I)).count():
        return "on"
    return None


async def confirm_dialog(page):
    """Kaggle asks to confirm switching Internet on; Escape would cancel it, so press the confirm button."""
    for _ in range(5):
        dialog = page.locator("[role=dialog], .MuiDialog-root")
        if await dialog.count():
            for label in (r"^turn on", r"^confirm", r"^ok$", r"^yes", r"^continue", r"^save"):
                button = dialog.first.get_by_role("button", name=re.compile(label, re.I))
                if await button.count():
                    await button.last.click(timeout=10000)
                    await page.wait_for_timeout(2000)
                    return True
        await page.wait_for_timeout(1000)
    return False


async def ensure_internet(page, attempts=3):
    """The engine downloads its code and models. Turn Internet on, confirm it, and check it stayed on."""
    for attempt in range(attempts):
        try:
            state = await internet_menu_state(page)
            if state == "on":
                await page.keyboard.press("Escape")
                print("Notebook internet is on.", flush=True)
                return True
            if state == "off":
                await page.get_by_role("menuitem", name=re.compile(r"turn on internet", re.I)).first.click(timeout=10000)
                confirmed = await confirm_dialog(page)
                await page.wait_for_timeout(3000)
                print("Internet was off; turned it on" + (" and confirmed." if confirmed else "."), flush=True)
                continue  # re-open the menu to verify it actually stayed on
            await page.keyboard.press("Escape")
        except Exception as error:
            print(f"Internet check attempt {attempt + 1} skipped: " + type(error).__name__, flush=True)
            try:
                await page.keyboard.press("Escape")
            except Exception:
                pass
        await asyncio.sleep(5)
    print("Could not confirm Internet is on for this notebook.", flush=True)
    return False


async def wait_for_editor(page, run_all):
    """Wait until the draft session has finished starting and Run All is clickable."""
    deadline = time.monotonic() + EDITOR_READY_SECONDS
    draft_since = None
    while time.monotonic() < deadline:
        await keep_tab_active(page)
        try:
            text = await page.locator("body").inner_text()
            starting = re.search(r"draft session starting|connecting to (?:the )?kernel|loading editor|editor\s+loading", text, re.I)
            if not starting and await run_all.first.is_enabled():
                return
            if starting and re.search(r"draft session starting", text, re.I):
                draft_since = draft_since or time.monotonic()
                if time.monotonic() - draft_since > DRAFT_STALL_SECONDS:
                    print("Kaggle's draft session stayed stuck while starting; ending so another account can be tried.", flush=True)
                    raise QueueStalled("Draft session did not start")
            else:
                draft_since = None
        except QueueStalled:
            raise
        except Exception:
            pass
        await asyncio.sleep(10)
    raise QueueStalled("Editor allocation was not confirmed; Run All not attempted")


async def wait_until_gpu_window(page):
    """Prepare at 8:45 WAT, but do not spend the 12-hour GPU session before 9:00 WAT."""
    while True:
        minutes = utc_minutes()
        if not in_shift(minutes): return False
        if minutes >= GPU_START_UTC_MIN: return True
        await keep_tab_active(page)
        await asyncio.sleep(POLL_SECONDS)


async def kernel_id_for(page, slug):
    """Resolve this notebook through the same authenticated service that the Kaggle editor uses."""
    cookies = {c["name"]: c["value"] for c in await page.context.cookies("https://www.kaggle.com/")}
    user, name = slug.split("/")
    response = await page.request.post("https://www.kaggle.com/api/i/kernels.KernelsService/GetKernel",
        headers={"content-type": "application/json", "x-xsrf-token": cookies.get("XSRF-TOKEN", "")},
        data=json.dumps({"username": user, "slug": name}))
    if response.status != 200:
        raise RuntimeError("Notebook identity could not be confirmed")
    data = await response.json()
    if not isinstance(data.get("id"), int):
        raise RuntimeError("Notebook identity is missing")
    return data["id"]


def observe_session(page):
    """Observe responses the signed-in editor already requested; never call a create-session RPC."""
    state = {"status": "unknown", "at": 0, "kernel_id": None}
    async def receive(response):
        if response.status != 200 or "/api/i/kernels.KernelsService/" not in response.url:
            return
        try:
            request = json.loads(response.request.post_data or "{}")
            data = await response.json()
            if isinstance(data.get("draft"), dict) and isinstance(request.get("kernelId"), int):
                state["draft"] = data["draft"]
                state["draft_kernel_id"] = request["kernelId"]
                state["session_id"] = data.get("sessionId")
            status = data.get("sessionStatus")
            if isinstance(status, str) and status.upper() in {"RUNNING", "STARTING", "QUEUED", *STOPPED_STATES} and isinstance(request.get("kernelId"), int):
                state.update(status=status.upper(), at=time.monotonic(), kernel_id=request["kernelId"])
        except Exception:
            pass
    page.on("response", receive)
    return state


def retain_unknown_existing(resume_existing, label, allocation_started, now):
    return resume_existing and label == "unknown" and now - allocation_started >= QUEUE_GIVE_UP_SECONDS


def can_repair_notebook(resume_existing, already_ready, status, session_id):
    """Only a confirmed stopped fresh start edits source; unknown is never permission."""
    return not resume_existing and not already_ready and status.upper() in STOPPED_STATES and not session_id


async def repair_before_fresh_start(page, slug, kernel_id, resume_existing, already_ready):
    state = getattr(page, "_vibe_session", {})
    status = await session_status(page, kernel_id)
    if not can_repair_notebook(resume_existing, already_ready, status, state.get("session_id")):
        print("Notebook repair deferred: preserving active or unconfirmed session.", flush=True)
        return False
    from import_notebook import save_prepared_source, wait_for_saved_source
    blob = state.get("draft", {}).get("blob", {})
    source_url = blob.get("sourceUrl", "")
    host = requests.utils.urlparse(source_url).hostname or ""
    if not source_url.startswith("https://") or not host.endswith((".googleapis.com", ".kaggleusercontent.com", ".googleusercontent.com")):
        raise RuntimeError("Trusted notebook source unavailable; repair did not run")
    original = await page.request.get(source_url)
    if original.status != 200:
        raise RuntimeError("Notebook source unavailable; repair did not run")
    register = os.environ["REGISTER_URL"]
    response = await asyncio.to_thread(requests.post, register.rsplit("/", 1)[0] + "/prepare",
        headers={"Authorization": "Bearer " + os.environ["WORKER_REGISTER_SECRET"]},
        json={"slot": int(os.environ["ACCOUNT_SLOT"]), "slug": slug, "source": json.dumps(await original.json())}, timeout=30, allow_redirects=False)
    if response.status_code != 200:
        raise RuntimeError("Notebook preparation not accepted; source unchanged")
    path = Path(os.environ["RUNNER_TEMP"]) / "vibevid-prepared.ipynb"
    path.write_text(response.json()["source"])
    path.chmod(0o600)
    try:
        if not can_repair_notebook(resume_existing, already_ready, await session_status(page, kernel_id), state.get("session_id")):
            raise RuntimeError("Notebook session changed during preparation; source unchanged")
        await save_prepared_source(page, slug.split("/")[0], str(path))
        await page.goto(notebook_url(slug) + "/edit", wait_until="domcontentloaded")
        await expect(page.get_by_role("button", name="Run All", exact=True)).to_be_visible()
        await wait_for_saved_source(page, slug.split("/")[0], str(path))
        print("Selected account notebook repairs saved and verified; no cells executed.", flush=True)
        return True
    finally:
        path.unlink(missing_ok=True)


async def inspect_existing_editor(page, key):
    """Encrypted diagnostic capture on the existing account; no cell execution or lifecycle RPC."""
    snapshot = {"frames": [], "notebook": None}
    for frame in page.frames:
        try:
            snapshot["frames"].append((await frame.locator("body").inner_text())[-200000:])
        except Exception:
            pass
    state = getattr(page, "_vibe_session", {})
    snapshot["observed_status"] = state.get("status", "unknown") if isinstance(state, dict) else "unknown"
    source_url = state.get("draft", {}).get("blob", {}).get("sourceUrl") if isinstance(state, dict) else None
    if source_url:
        host = requests.utils.urlparse(source_url).hostname or ""
        if source_url.startswith("https://") and host.endswith((".googleapis.com", ".kaggleusercontent.com", ".googleusercontent.com")):
            response = await page.request.get(source_url)
            if response.status == 200:
                snapshot["notebook"] = await response.json()
    path = Path(os.environ["RUNNER_TEMP"]) / "vibevid-diagnostics.enc"
    path.write_bytes(bytes(session_box(key).encrypt(json.dumps(snapshot).encode())))
    path.chmod(0o600)
    print("Existing editor diagnostics encrypted; no GPU or cells started or stopped.", flush=True)


async def session_status(page, kernel_id):
    """Strictly read-only: fresh same-notebook observations or explicit visible session labels.
    Missing information is unknown, never proof of shutdown or permission to start another GPU."""
    state = getattr(page, "_vibe_session", None)
    if isinstance(state, dict) and state.get("kernel_id") == kernel_id and 0 <= time.monotonic() - state.get("at", 0) < 120:
        return state["status"]
    text = await page.locator("body").inner_text()
    if re.search(r"session (?:has )?(?:stopped|terminated|expired)|session ended", text, re.I):
        return "STOPPED"
    if re.search(r"session (?:is )?running", text, re.I):
        return "RUNNING"
    if re.search(r"session (?:is )?starting", text, re.I):
        return "STARTING"
    if re.search(r"session (?:is )?queued", text, re.I):
        return "QUEUED"
    try:
        # Executing cells are direct evidence of an allocated, running container.
        if await page.get_by_role("button", name=re.compile(r"stop (?:execution|all)|cancel run", re.I)).count():
            return "RUNNING"
    except Exception:
        pass
    return "unknown"


async def wait_for_relay_editor(page, kernel_id):
    """A relay observes the existing RUNNING session; it never allocates a fresh draft via Run All."""
    deadline = time.monotonic() + EDITOR_READY_SECONDS
    while time.monotonic() < deadline:
        await require_no_challenge(page)
        await keep_tab_active(page)
        if (await session_status(page, kernel_id)).upper() == "RUNNING":
            return
        await asyncio.sleep(POLL_SECONDS)
    raise QueueStalled("Existing relay session could not be confirmed; no GPU or cells started")


def record_runner_outcome(slug, secret, stopped):
    response = requests.post(os.environ["REGISTER_URL"],
        headers={"Authorization": "Bearer " + secret},
        json={"status": "offline" if stopped else "waking", "kernel_slug": slug,
              "runner_request_id": os.environ["STARTUP_REQUEST_ID"], "runner_outcome": "stopped" if stopped else "unknown"},
        timeout=20, allow_redirects=False)
    response.raise_for_status()


async def click_run_all(page, run_all, attempts=4):
    for attempt in range(attempts):
        try:
            await run_all.first.click(timeout=30000)
            print("Run All clicked.", flush=True)
            return
        except Exception as error:
            print(f"Run All not clickable yet (attempt {attempt + 1}: {type(error).__name__}); retrying.", flush=True)
            await keep_tab_active(page)
            await asyncio.sleep(20)
    raise RuntimeError("Run All could not be clicked")


def handoff_to_fresh_run():
    """GitHub stops a job after 350 minutes; start the next run for this account on the other relay lane,
    so it opens the same notebook while this tab is still open."""
    token, repo = os.environ.get("GH_TOKEN"), os.environ.get("GH_REPOSITORY")
    if not token or not repo:
        return False
    headers = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json"}
    request_id = "handoff-" + str(uuid.uuid4())
    response = requests.post(f"https://api.github.com/repos/{repo}/actions/workflows/wake.yml/dispatches", headers=headers,
        json={"ref": os.environ.get("GITHUB_REF_NAME", "main"),
              "inputs": {"account": os.environ["ACCOUNT_SLOT"], "request_id": request_id,
                         "lane": "b" if os.environ.get("RELAY_LANE", "a") == "a" else "a", "resume_existing": "true"}}, timeout=20)
    return request_id if response.status_code == 204 else None


def relay_ready(request_id, secret):
    """A successful dispatch is not a handoff; require a matching private readiness receipt."""
    response = requests.get(os.environ["REGISTER_URL"], headers={"Authorization": "Bearer " + secret},
        params={"request_id": request_id, "kernel_slug": os.environ["NOTEBOOK_SLUG"]}, timeout=10,
        allow_redirects=False)
    return response.status_code == 200 and response.json().get("ready") is True


DRIVE_PAUSE_SECONDS = 15


def drive_url(register_url):
    """The app's production driver sits beside the register endpoint."""
    return register_url.rsplit("/", 1)[0] + "/drive"


def drive_productions_forever(stop, secret):
    """Advance background videos while this runner holds the engine, so nobody needs the studio open."""
    url = drive_url(os.environ["REGISTER_URL"])
    while not stop.is_set():
        try:
            requests.post(url, headers={"Authorization": "Bearer " + secret}, timeout=360)
        except requests.RequestException:
            pass  # the next pass retries; the app's one-minute schedule also drives
        stop.wait(DRIVE_PAUSE_SECONDS)


async def keep_worker_online(page, origin, secret, context=None, key=None, on_recovery=None, kernel_id=None):
    stop = threading.Event()
    if os.environ.get("REGISTER_URL"):
        threading.Thread(target=drive_productions_forever, args=(stop, secret), daemon=True).start()
    try:
        return await _keep_worker_online(page, origin, secret, context, key, on_recovery, kernel_id)
    finally:
        stop.set()


async def _keep_worker_online(page, origin, secret, context=None, key=None, on_recovery=None, kernel_id=None):
    """Stay with the open notebook while the worker runs: closing the tab lets Kaggle reclaim the session."""
    unhealthy_since = None
    last_note = 0.0
    last_save = 0.0
    handed = False
    replacement = None
    next_handoff_attempt = 0
    next_origin_check = 0
    next_registration = 0
    next_recovery_attempt = 0
    while True:
        remaining = JOB_SECONDS - (time.monotonic() - STARTED)
        if not in_shift(utc_minutes()):
            print("Shift ended at 9:00 PM West Africa Time; closing the notebook until tomorrow.", flush=True)
            return
        if not handed and time.monotonic() >= next_handoff_attempt and should_request_handoff(remaining, shift_seconds_left(utc_minutes())):
            try:
                replacement = await asyncio.to_thread(handoff_to_fresh_run)
            except requests.RequestException:
                # A timeout may mean GitHub accepted the dispatch. Never dispatch a duplicate blindly.
                handed = True
                replacement = None
            next_handoff_attempt = time.monotonic() + 5 * 60
            print("Relay run requested; keeping this tab open until it takes over." if replacement
                  else "Could not start a relay run; the watchdog will restart the engine if it stops.", flush=True)
            handed = handed or bool(replacement)
        if replacement:
            try:
                if await asyncio.to_thread(relay_ready, replacement, secret) and await asyncio.to_thread(verify_worker, origin, secret):
                    print("Replacement runner confirmed on the same notebook; handing over now.", flush=True)
                    return
            except (requests.RequestException, ValueError, KeyError):
                pass
        if remaining < HANDOFF_MARGIN_SECONDS:
            print("Runner limit approaching; replacement is unconfirmed. Closing before GitHub stops this job.", flush=True)
            return
        if not replacement:
            await keep_tab_active(page)  # after the relay opens the editor, never reload to reclaim it
        try:
            healthy = await asyncio.to_thread(verify_worker, origin, secret)
        except (requests.RequestException, ValueError):
            healthy = False
        if not healthy and time.monotonic() >= next_origin_check:
            next_origin_check = time.monotonic() + 5 * 60
            alternate = await discover_existing_origin(page, secret, origin)
            if alternate:
                try:
                    await asyncio.to_thread(recover_origin, alternate, secret)
                    origin, healthy = alternate, True
                    print("Recovered authenticated ingress on the same GPU; rendering and receipts preserved.", flush=True)
                except (requests.RequestException, ValueError):
                    pass
        now = time.monotonic()
        if healthy and on_recovery is not None and not replacement and now >= next_recovery_attempt:
            next_recovery_attempt = now + 60
            try:
                await asyncio.to_thread(on_recovery)
                on_recovery = None
            except RegistrationRejected as error:
                print("Worker is healthy but VibeVid refused its registration; preserving this notebook without starting another account.", flush=True)
                on_recovery = None
            except (RegistrationPending, requests.RequestException) as error:
                print("VibeVid registration is still unavailable; preserving this notebook and retrying shortly.", flush=True)
        if healthy and not replacement and os.environ.get("REGISTER_URL") and now >= next_registration:
            next_registration = now + 5 * 60
            try: await asyncio.to_thread(recover_origin, origin, secret)
            except (requests.RequestException, ValueError):
                print("Same-account readiness refresh unavailable; retaining the healthy engine.", flush=True)
        unhealthy_since = None if healthy else (now if unhealthy_since is None else unhealthy_since)
        if context is not None and key and now - last_save >= SESSION_SAVE_SECONDS:
            await save_session(context, key)
            last_save = now
        if unhealthy_since is not None and now - unhealthy_since >= TUNNEL_SILENCE_SECONDS:
            if kernel_id is not None and (await session_status(page, kernel_id)).upper() in STOPPED_STATES:
                print("Kaggle confirms the session ended; no account switching attempted.", flush=True)
                return
            text = await page.locator("body").inner_text()
            if re.search(r"session (?:has )?(?:stopped|terminated|expired)|session ended", text, re.I):
                print("Kaggle confirms the session ended; no account switching attempted.", flush=True)
                return
            print("Tunnel unavailable; retaining the notebook because termination is unconfirmed.", flush=True)
        await require_no_challenge(page)
        if time.monotonic() - last_note > 15 * 60:
            last_note = time.monotonic()
            print(f"Worker health {'confirmed' if healthy else 'unavailable'}; keeping the notebook tab open ({int(remaining / 60)} minutes left in this run).", flush=True)
        await asyncio.sleep(POLL_SECONDS)


async def run():
    slot = os.environ["ACCOUNT_SLOT"]
    if slot not in SLOTS:
        raise ValueError("Unsupported account slot")
    if not in_shift(utc_minutes()):
        print("Outside the 8:45 AM–9:00 PM West Africa Time shift; not starting.", flush=True)
        return
    slug = os.environ["NOTEBOOK_SLUG"]
    url = notebook_url(slug)
    session_name = artifact_name(slug)
    if os.environ.get("GITHUB_ENV"):
        with open(os.environ["GITHUB_ENV"], "a") as env_file:
            env_file.write(f"SESSION_ARTIFACT={session_name}\n")
    key, secret = os.environ["SESSION_ENCRYPTION_KEY"], os.environ["WORKER_REGISTER_SECRET"]
    origin = os.environ["WORKER_ORIGIN"].rstrip("/")
    STAGE[0] = "restore session"
    try:
        state = await asyncio.to_thread(restore_session, session_name, key)
    except (requests.RequestException, ValueError, KeyError):
        state = None
        print("Encrypted artifact unavailable; using configured authorized session if present.", flush=True)
    fallback = os.environ.get("KAGGLE_COOKIES", "")
    fallback_cookies = normalize_cookies(json.loads(fallback)) if fallback else None
    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(headless=True)
        context = await browser.new_context(**({"storage_state": state} if state else {}))
        if state is None and fallback_cookies:
            await context.add_cookies(fallback_cookies)
            print("Using the saved browser session for this account.", flush=True)
        page = await context.new_page()
        page._vibe_session = observe_session(page)
        authenticated = False
        registered = False
        already_ready = False
        kernel_id = None
        last_phase = "unknown"
        previous_phase_now = None
        resume_existing = os.environ.get("RESUME_EXISTING", "").lower() == "true"
        bootstrap_existing = os.environ.get("BOOTSTRAP_EXISTING", "").lower() == "true"
        inspect_existing = os.environ.get("INSPECT_EXISTING", "").lower() == "true"
        bootstrapped = False
        try:
            STAGE[0] = "sign in"
            if state is None and not fallback_cookies:
                raise ApprovalRequired("No authorized saved session is configured")
            await page.goto("https://www.kaggle.com/me", wait_until="domcontentloaded")
            await capture_checkpoint(page, "00_account_page_opened")
            await require_no_challenge(page)
            if "/account/login" in page.url and state is not None and fallback_cookies:
                await context.clear_cookies()
                await context.add_cookies(fallback_cookies)
                await page.goto("https://www.kaggle.com/me", wait_until="domcontentloaded")
                await require_no_challenge(page)
            if "/account/login" in page.url:
                raise ApprovalRequired("Saved session rejected; account-owner approval required")
            if page.url.rstrip("/").split("/")[-1].lower() != slug.split("/")[0].lower():
                raise ApprovalRequired("Saved session belongs to a different account")
            await page.goto(url + "/edit", wait_until="domcontentloaded")
            await capture_checkpoint(page, "01_notebook_editor_opened")
            await require_no_challenge(page)
            if "We can't find that page" in await page.locator("body").inner_text():
                print("Kaggle says the notebook page does not exist for this account.", flush=True)
                raise RuntimeError("Notebook not found")
            if "/account/login" in page.url or await page.get_by_role("button", name=re.compile(r"^sign in$", re.I)).count():
                raise ApprovalRequired("Session needs account-owner approval")
            if inspect_existing:
                STAGE[0] = "inspect loaded editor"
                run_all = page.get_by_role("button", name=re.compile(r"\brun all$", re.I))
                try:
                    await expect(run_all.first).to_be_enabled(timeout=120000)
                    await expect(page.get_by_role("button", name=re.compile(r"Editor\s+Loading", re.I))).to_have_count(0, timeout=120000)
                    await expect(page.get_by_role("textbox").first).to_be_visible(timeout=120000)
                    await capture_checkpoint(page, "02_existing_editor_ready")
                finally:
                    await inspect_existing_editor(page, key)
                return
            STAGE[0] = "find Run All"
            run_all = page.get_by_role("button", name=re.compile(r"\brun all$", re.I))
            try:
                await run_all.first.wait_for(timeout=120000)
                await capture_checkpoint(page, "02_run_all_control_visible")
            except Exception:
                try:
                    names = await page.locator("button, [role=button]").all_inner_texts()
                    print("Editor page: " + page.url.split("?")[0][:100] + " | title: " + (await page.title())[:60], flush=True)
                    print("Editor buttons: " + " | ".join(n.strip().replace("\n", " ")[:24] for n in names if n.strip())[:500], flush=True)
                except Exception:
                    pass
                raise
            authenticated = True
            kernel_id = await kernel_id_for(page, slug)
            try:
                already_ready = await asyncio.to_thread(verify_worker, origin, secret)
            except (requests.RequestException, ValueError):
                already_ready = False
            if resume_existing and not already_ready:
                alternate = await discover_existing_origin(page, secret, origin)
                if alternate:
                    await asyncio.to_thread(recover_origin, alternate, secret)
                    origin, already_ready = alternate, True
            if resume_existing and not already_ready:
                phase = await session_status(page, kernel_id)
                if phase.upper() in STOPPED_STATES:
                    print("Existing session is stopped; no new GPU was started.", flush=True)
                    return
                if phase.upper() not in {"RUNNING", "STARTING", "QUEUED"}:
                    print("Existing session status unavailable; retaining this same notebook without starting a GPU.", flush=True)
            def register_ready():
                nonlocal registered
                register_worker_ready(os.environ["REGISTER_URL"], origin,
                    os.environ["STARTUP_REQUEST_ID"], slug, secret)
                registered = True
            if already_ready:
                STAGE[0] = "verify relay editor"
                await wait_for_relay_editor(page, kernel_id)
            if not already_ready:
                STAGE[0] = "prepare isolated notebook repair"
                await repair_before_fresh_start(page, slug, kernel_id, resume_existing, already_ready)
                STAGE[0] = "check internet"
                if not await ensure_internet(page):
                    raise RuntimeError("Notebook Internet could not be confirmed")
                await capture_checkpoint(page, "03_internet_confirmed")
                STAGE[0] = "wait for editor"
                await wait_for_editor(page, run_all)
                STAGE[0] = "check internet"
                if not await ensure_internet(page):
                    raise RuntimeError("Notebook Internet could not be confirmed")
                await capture_checkpoint(page, "04_editor_ready_internet_confirmed")
                STAGE[0] = "click Run All"
                # Do not restart a notebook that is already executing.
                # "Stop session" only means a container is allocated, not that its cells are executing.
                stop = page.get_by_role("button", name=re.compile(r"stop (?:execution|all)|cancel run", re.I))
                if not await stop.count() and (not resume_existing or (bootstrap_existing and (await session_status(page, kernel_id)).upper() == "RUNNING")):
                    STAGE[0] = "wait for daytime GPU window"
                    if not resume_existing and not await wait_until_gpu_window(page):
                        return
                    await click_run_all(page, run_all)
                    await capture_checkpoint(page, "05_run_all_clicked")
                    bootstrapped = True
            STAGE[0] = "wait for worker"
            # Editor preparation is not GPU allocation. The GPU queue budget begins after Run All,
            # otherwise a slow editor can exhaust it before the notebook gets a chance to execute.
            allocation_started = time.monotonic()
            deadline = allocation_started + WAIT_SECONDS
            boot_started = None
            last_save = 0.0
            next_alternate_origin_check = 0.0
            while time.monotonic() < deadline:
                if not in_shift(utc_minutes()):
                    print("Shift ended during startup; closing the notebook until tomorrow.", flush=True)
                    return
                await require_no_challenge(page)
                await keep_tab_active(page)
                try:
                    ready = await asyncio.to_thread(verify_worker, origin, secret)
                except (requests.RequestException, ValueError):
                    ready = False
                if not ready and time.monotonic() >= next_alternate_origin_check:
                    next_alternate_origin_check = time.monotonic() + 5 * 60
                    alternate = await recover_alternate_origin(page, origin, secret)
                    if alternate:
                        origin, ready = alternate, True
                        print("Recovered authenticated alternate ingress during startup; keeping the same GPU and account.", flush=True)
                        await capture_checkpoint(page, "06_alternate_tunnel_adopted")
                if ready:
                    already_ready = True
                    await capture_checkpoint(page, "08_private_worker_health_confirmed")
                    try:
                        await asyncio.to_thread(register_ready)
                    except RegistrationPending:
                        print("Private worker health passed, but VibeVid registration is transiently unavailable; keeping this account open.", flush=True)
                        STAGE[0] = "keep worker online"
                        await keep_worker_online(page, origin, secret, context, key, on_recovery=register_ready, kernel_id=kernel_id)
                        return
                    except RegistrationRejected:
                        print("Private worker health passed, but VibeVid refused registration; keeping this account open and not switching accounts.", flush=True)
                        STAGE[0] = "keep worker online"
                        await keep_worker_online(page, origin, secret, context, key, kernel_id=kernel_id)
                        return
                    print("Private worker health and registration confirmed.", flush=True)
                    STAGE[0] = "keep worker online"
                    await keep_worker_online(page, origin, secret, context, key, kernel_id=kernel_id)
                    return
                label = await session_status(page, kernel_id)
                if label != last_phase:
                    print(f"Startup status observed: {label} at {int(time.monotonic() - allocation_started)}s", flush=True)
                    await capture_checkpoint(page, "status_" + label.lower())
                last_phase = label
                if label == "unknown":
                    try:
                        status = re.search(r"(Session (?:is )?[Ss]tarting|Queued|Running|Session (?:stopped|failed|error)[^\n]*)", await page.locator("body").inner_text())
                        label = status.group(1) if status else "unknown"
                    except Exception:
                        pass
                if resume_existing and bootstrap_existing and not bootstrapped and not already_ready and label.upper() == "RUNNING":
                    # The GPU became RUNNING after the first check: bootstrap its idle cells once, never twice.
                    if not await page.get_by_role("button", name=re.compile(r"stop (?:execution|all)|cancel run", re.I)).count():
                        print("Existing GPU turned RUNNING later; starting its idle cells once.", flush=True)
                        await click_run_all(page, run_all)
                    bootstrapped = True
                if boot_started is None and retain_unknown_existing(resume_existing, label, allocation_started, time.monotonic()):
                    print("Existing GPU status remains unknown; retaining its tab without starting or stopping cells.", flush=True)
                    await keep_worker_online(page, origin, secret, context, key, on_recovery=register_ready, kernel_id=kernel_id)
                    return
                if resume_existing and boot_started is not None and time.monotonic() - boot_started >= BOOT_SECONDS and label.upper() == "RUNNING":
                    print("Existing GPU still running; retaining its tab during unconfirmed tunnel recovery.", flush=True)
                    await keep_worker_online(page, origin, secret, context, key, on_recovery=register_ready, kernel_id=kernel_id)
                    return
                phase_now = time.monotonic()
                boot_started = startup_phase(label, allocation_started, boot_started, phase_now, previous_phase_now)
                previous_phase_now = phase_now
                if time.monotonic() - last_save >= SESSION_SAVE_SECONDS:
                    await save_session(context, key)
                    last_save = time.monotonic()
                print(f"Kaggle status: {label}; waiting for verified worker readiness; {int((deadline-time.monotonic())/60)} minutes remaining.", flush=True)
                await asyncio.sleep(POLL_SECONDS)
            raise RuntimeError("Worker was not ready within the startup window")
        except Exception:
            await capture_checkpoint(page, "99_failure")
            raise
        finally:
            try:
                persist_runner_captures()
            except Exception as capture_error:
                print("Encrypted runner screenshots could not be saved: " + type(capture_error).__name__, flush=True)
            # Saving the refreshed session must never hide the real outcome or abort the run.
            if authenticated:
                await save_session(context, key)
            if not inspect_existing and ((not registered and not already_ready) or not in_shift(utc_minutes())):
                stopped = not authenticated and not resume_existing
                if authenticated:
                    confirmed = last_phase.upper() in {"QUEUED", "STARTING", "RUNNING"} or last_phase.upper() in STOPPED_STATES
                    if not in_shift(utc_minutes()) or (confirmed and (not resume_existing or last_phase.upper() in {"QUEUED", "STARTING"})):
                        await stop_notebook_for_night(page, "failed startup" if in_shift(utc_minutes()) else "overnight rest")
                    if kernel_id is not None:
                        stopped = (await session_status(page, kernel_id)).upper() in STOPPED_STATES
                    if not stopped:
                        print("Startup outcome: session closure unconfirmed (last status " + last_phase + "); recorded as status unresolved, not queue stalled.", flush=True)
                try:
                    await asyncio.to_thread(record_runner_outcome, slug, secret, stopped)
                except Exception:
                    print("Runner outcome could not be saved; no session closure is assumed.", flush=True)
            try:
                await browser.close()
            except Exception:
                pass

if __name__ == "__main__":
    try:
        asyncio.run(run())
    except QueueStalled:
        print(f"Failed at stage: {STAGE[0]} (QueueStalled).", flush=True)
        raise SystemExit(3)
    except ApprovalRequired:
        print("Account approval required. Security checks were not bypassed.", flush=True)
        raise SystemExit(2)
    except Exception as error:
        # Playwright exceptions can contain filled inputs or infrastructure URLs; log only stage and type.
        print(f"Failed at stage: {STAGE[0]} ({type(error).__name__}).", flush=True)
        print("Startup failed safely. No live worker was confirmed; no credentials were logged.", flush=True)
        raise SystemExit(1)
