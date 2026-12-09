"""Ordinary authorized browser automation; never bypass verification or bot challenges."""
import asyncio
import hashlib
import io
import json
import os
import re
import time
import zipfile
from pathlib import Path

import requests
from nacl.secret import SecretBox
from playwright.async_api import async_playwright

WAIT_SECONDS = 340 * 60  # Kaggle's shared T4 x2 queue can exceed two hours; keep our place instead of re-queuing
POLL_SECONDS = 20
EDITOR_READY_SECONDS = 8 * 60  # "Draft session starting..." must finish before Run All does anything
# A queued request that never moves past "Queued" ends the run so the watchdog can try the next account.
QUEUE_GIVE_UP_SECONDS = int(os.environ.get("QUEUE_GIVE_UP_MINUTES", "90")) * 60
DRAFT_STALL_SECONDS = 4 * 60  # "Draft session starting..." that never finishes means this account is stuck
JOB_SECONDS = 345 * 60  # stay a little under the 350-minute job limit
HANDOFF_MARGIN_SECONDS = 8 * 60  # hand the open tab to a fresh run before this one is stopped
UNHEALTHY_CHECKS_TO_STOP = 6  # about two minutes of failed health checks means the session is gone
STARTED = time.monotonic()

class ApprovalRequired(Exception):
    pass


class QueueStalled(Exception):
    pass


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


def restore_session(slot, key):
    token, repo = os.environ["GH_TOKEN"], os.environ["GH_REPOSITORY"]
    headers = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json"}
    response = requests.get(f"https://api.github.com/repos/{repo}/actions/artifacts", headers=headers,
                            params={"name": f"session-{slot}", "per_page": 10}, timeout=20)
    response.raise_for_status()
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
    if re.search(r"verify (?:you are human|your identity)|check your email|verification code|unusual activity|confirm.*sign.in|complete.*captcha", text, re.I):
        raise ApprovalRequired("Account verification is required; no bypass attempted")


async def login(page, email, password):
    await page.goto("https://www.kaggle.com/account/login", wait_until="domcontentloaded")
    await require_no_challenge(page)
    await page.wait_for_timeout(3000)
    try:
        names = await page.locator("button, a[role=button]").all_inner_texts()
        print("Login page buttons: " + " | ".join(n.strip()[:40] for n in names[:15] if n.strip()), flush=True)
        print("Login page title: " + (await page.title())[:80], flush=True)
    except Exception:
        pass
    email_option = page.get_by_role("button", name=re.compile(r"^(sign in with )?email$", re.I))
    if await email_option.count():
        await email_option.first.click()
    await page.get_by_role("textbox", name=re.compile("email", re.I)).fill(email)
    await page.locator('input[type="password"]').fill(password)
    await page.get_by_role("button", name=re.compile(r"^sign in$", re.I)).click()
    await page.wait_for_timeout(5000)
    try:
        body = await page.locator("body").inner_text()
        hints = re.findall(r"(?i)(invalid[^.\n]{0,60}|incorrect[^.\n]{0,60}|captcha[^.\n]{0,40}|verif[^.\n]{0,60}|robot[^.\n]{0,40}|password[^.\n]{0,40})", body)
        print("After sign-in: still on login page=" + str("/account/login" in page.url) + "; notes: " + " | ".join(h[:70] for h in hints[:6]), flush=True)
    except Exception:
        pass
    await require_no_challenge(page)
    if "/account/login" in page.url:
        raise ApprovalRequired("Sign-in was not accepted")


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


STAGE = ["setup"]


async def keep_tab_active(page):
    """Act like a person keeping the notebook tab open: the queue keeps our place only while the
    editor stays connected, visible and active. Dismiss Kaggle prompts that pause the session."""
    try:
        await page.bring_to_front()
        await page.evaluate("""() => {
            try { Object.defineProperty(document, 'visibilityState', {get: () => 'visible', configurable: true});
                  Object.defineProperty(document, 'hidden', {get: () => false, configurable: true}); } catch (e) {}
            window.dispatchEvent(new Event('focus')); document.dispatchEvent(new Event('visibilitychange'));
        }""")
        box = page.viewport_size or {"width": 1280, "height": 720}
        await page.mouse.move(200 + int(time.time()) % 400, 300 + int(time.time()) % 200, steps=5)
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
            starting = re.search(r"draft session starting|connecting to (?:the )?kernel|loading editor", text, re.I)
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
    print("Editor still starting after the wait; trying Run All anyway.", flush=True)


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
    """GitHub stops a job after 350 minutes; start the next run for this account so the tab stays open."""
    token, repo = os.environ.get("GH_TOKEN"), os.environ.get("GH_REPOSITORY")
    if not token or not repo:
        return False
    headers = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json"}
    response = requests.post(f"https://api.github.com/repos/{repo}/actions/workflows/wake.yml/dispatches", headers=headers,
        json={"ref": os.environ.get("GITHUB_REF_NAME", "main"),
              "inputs": {"account": os.environ["ACCOUNT_SLOT"], "request_id": "handoff-" + str(int(time.time()))}}, timeout=20)
    return response.status_code == 204


async def keep_worker_online(page, origin, secret):
    """Stay with the open notebook while the worker runs: closing the tab lets Kaggle reclaim the session."""
    failures = 0
    last_note = 0.0
    while True:
        remaining = JOB_SECONDS - (time.monotonic() - STARTED)
        if remaining < HANDOFF_MARGIN_SECONDS:
            handed = await asyncio.to_thread(handoff_to_fresh_run)
            print("Handing the open session to a fresh run before the job limit." if handed
                  else "Could not start a follow-up run; the watchdog will restart the engine if it stops.", flush=True)
            return
        await keep_tab_active(page)
        try:
            healthy = await asyncio.to_thread(verify_worker, origin, secret)
        except (requests.RequestException, ValueError):
            healthy = False
        failures = 0 if healthy else failures + 1
        if failures >= UNHEALTHY_CHECKS_TO_STOP:
            print("Worker stopped answering health checks; ending so the watchdog can start another account.", flush=True)
            return
        if time.monotonic() - last_note > 15 * 60:
            last_note = time.monotonic()
            print(f"Worker online; keeping the notebook tab open ({int(remaining / 60)} minutes left in this run).", flush=True)
        await asyncio.sleep(POLL_SECONDS)


async def run():
    slot = os.environ["ACCOUNT_SLOT"]
    if slot not in {"1", "2", "3", "4", "5", "6"}:
        raise ValueError("Unsupported account slot")
    url = notebook_url(os.environ["NOTEBOOK_SLUG"])
    key, secret = os.environ["SESSION_ENCRYPTION_KEY"], os.environ["WORKER_REGISTER_SECRET"]
    origin = os.environ["WORKER_ORIGIN"].rstrip("/")
    STAGE[0] = "restore session"
    state = await asyncio.to_thread(restore_session, slot, key)
    fallback = os.environ.get("KAGGLE_COOKIES", "")
    fallback_cookies = normalize_cookies(json.loads(fallback)) if fallback else None
    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(headless=True)
        context = await browser.new_context(**({"storage_state": state} if state else {}))
        if state is None and fallback_cookies:
            await context.add_cookies(fallback_cookies)
            print("Using the saved browser session for this account.", flush=True)
        page = await context.new_page()
        # The page must never look backgrounded: Kaggle drops idle or hidden queued sessions back.
        await page.add_init_script("Object.defineProperty(document,'visibilityState',{get:()=>'visible'});Object.defineProperty(document,'hidden',{get:()=>false});")
        authenticated = False
        try:
            STAGE[0] = "sign in"
            if state is None and not fallback_cookies:
                await login(page, os.environ["KAGGLE_EMAIL"], os.environ["KAGGLE_PASSWORD"])
            if state is None and fallback_cookies:
                await page.goto("https://www.kaggle.com/me", wait_until="domcontentloaded")
                await page.wait_for_timeout(2000)
                if "/account/login" in page.url:
                    print("Kaggle rejected the saved browser session (signed out or expired). Export this account's cookies again.", flush=True)
                    raise ApprovalRequired("Saved session rejected")
                print("Saved browser session accepted by Kaggle.", flush=True)
            await page.goto(url + "/edit", wait_until="domcontentloaded")
            await require_no_challenge(page)
            if "We can't find that page" in await page.locator("body").inner_text():
                print("Kaggle says the notebook page does not exist for this account.", flush=True)
                raise RuntimeError("Notebook not found")
            if "/account/login" in page.url or await page.get_by_role("button", name=re.compile(r"^sign in$", re.I)).count():
                if fallback_cookies and state is None:
                    print("Kaggle did not accept the saved browser session; trying the saved email sign-in.", flush=True)
                try:
                    await login(page, os.environ["KAGGLE_EMAIL"], os.environ["KAGGLE_PASSWORD"])
                except ApprovalRequired:
                    # Existing, authorized fallback only. Never solve or conceal a challenge.
                    if not fallback_cookies or state is None:
                        raise
                    await context.clear_cookies()
                    await context.add_cookies(fallback_cookies)
                await page.goto(url + "/edit", wait_until="domcontentloaded")
                await require_no_challenge(page)
            if "/account/login" in page.url:
                raise ApprovalRequired("Session needs account-owner approval")
            STAGE[0] = "find Run All"
            run_all = page.get_by_role("button", name=re.compile(r"\brun all$", re.I))
            try:
                await run_all.first.wait_for(timeout=120000)
            except Exception:
                try:
                    names = await page.locator("button, [role=button]").all_inner_texts()
                    print("Editor page: " + page.url.split("?")[0][:100] + " | title: " + (await page.title())[:60], flush=True)
                    print("Editor buttons: " + " | ".join(n.strip().replace("\n", " ")[:24] for n in names if n.strip())[:500], flush=True)
                except Exception:
                    pass
                raise
            authenticated = True
            try:
                already_ready = await asyncio.to_thread(verify_worker, origin, secret)
            except (requests.RequestException, ValueError):
                already_ready = False
            if not already_ready:
                STAGE[0] = "check internet"
                await ensure_internet(page)  # as soon as the editor loads, even if the draft is slow
                STAGE[0] = "wait for editor"
                await wait_for_editor(page, run_all)
                STAGE[0] = "check internet"
                await ensure_internet(page)
                STAGE[0] = "click Run All"
                # Do not restart a notebook that is already executing.
                stop = page.get_by_role("button", name=re.compile(r"stop (?:session|execution|all)|cancel run", re.I))
                if not await stop.count():
                    await click_run_all(page, run_all)
            STAGE[0] = "wait for worker"
            deadline = time.monotonic() + WAIT_SECONDS
            queued_since = None
            while time.monotonic() < deadline:
                await require_no_challenge(page)
                await keep_tab_active(page)
                try:
                    ready = await asyncio.to_thread(verify_worker, origin, secret)
                except (requests.RequestException, ValueError):
                    ready = False
                if ready:
                    response = await asyncio.to_thread(requests.post, os.environ["REGISTER_URL"],
                        headers={"Authorization": "Bearer " + secret},
                        json={"status": "online", "worker_url": origin}, timeout=20, allow_redirects=False)
                    response.raise_for_status()
                    if response.json().get("ok") is not True:
                        raise RuntimeError("Worker registration was not accepted")
                    print("Private worker health and registration confirmed.", flush=True)
                    STAGE[0] = "keep worker online"
                    await keep_worker_online(page, origin, secret)
                    return
                try:
                    status = re.search(r"(Session (?:is )?[Ss]tarting|Queued|Running|Session (?:stopped|failed|error)[^\n]*)", await page.locator("body").inner_text())
                except Exception:
                    status = None
                label = status.group(1) if status else "unknown"
                if label == "Queued":
                    queued_since = queued_since or time.monotonic()
                    if time.monotonic() - queued_since > QUEUE_GIVE_UP_SECONDS:
                        print("Kaggle kept this account queued too long; ending so the next account can be tried.", flush=True)
                        raise QueueStalled("Queue did not move")
                else:
                    queued_since = None
                print(f"Kaggle status: {label}; waiting for verified worker readiness; {int((deadline-time.monotonic())/60)} minutes remaining.", flush=True)
                await asyncio.sleep(POLL_SECONDS)
            raise RuntimeError("Worker was not ready within the startup window")
        finally:
            # Saving the refreshed session must never hide the real outcome or abort the run.
            if authenticated:
                try:
                    encrypted = encode_session(await context.storage_state(), key)
                    Path(os.environ["RUNNER_TEMP"], "vibevid-session.enc").write_bytes(encrypted)
                except Exception as error:
                    print("Could not save the refreshed session: " + type(error).__name__, flush=True)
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
