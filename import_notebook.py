"""One-time notebook setup for worker accounts, using each account's saved browser session.

Usage: python import_notebook.py <slot>:<username>:<notebook.ipynb> [...]
Opens (or creates) <username>/minimax-h3-turbo-int8-video-audio, imports the prepared notebook,
selects GPU T4 x2 and Internet. It never clicks Run All, so no GPU time is used.
Accounts are handled one at a time with a calm pause between them."""
import asyncio, base64, datetime, json, os, random, re, sys
from urllib.parse import urlsplit
from playwright.async_api import async_playwright, expect
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "github"))
from wake import normalize_cookies, ensure_internet, confirm_dialog, observe_session  # noqa: E402

NAME = "minimax-h3-turbo-int8-video-audio"

def observed_draft(page, kernel_id):
    state = getattr(page, "_vibe_session", None)
    if not isinstance(state, dict) or state.get("draft_kernel_id") != kernel_id or not isinstance(state.get("draft"), dict):
        raise RuntimeError("Saved notebook draft has not been observed; no create-session probe attempted")
    return state

def owner(raw):
    try:
        d = json.loads(raw)
        v = d["all_cookies"]["CLIENT-TOKEN"]["value"] if isinstance(d, dict) else next(c["value"] for c in d if c["name"] == "CLIENT-TOKEN")
        p = v.split(".")[1]; p += "=" * (-len(p) % 4)
        return json.loads(base64.urlsafe_b64decode(p)).get("sub", "").lower()
    except Exception:
        return None

def cookie_for(user):
    for k, v in sorted(os.environ.items(), key=lambda kv: not kv[0].lower().startswith("cookiesfor")):
        if re.match(r"(?i)coo[kl]i", k) and owner(v) == user.lower():
            return v
    return None

async def confirm_import_settings(page):
    """A changed Docker image replaces the editor with this confirmation until OK is pressed."""
    heading = page.get_by_role("heading", name="Settings Updated", exact=True)
    try:
        await expect(heading).to_be_visible(timeout=5000)
    except AssertionError:
        return False
    dialog = page.get_by_role("dialog").filter(has=heading)
    await dialog.get_by_role("button", name="OK", exact=True).click()
    await expect(heading).not_to_be_visible()
    print("Confirmed imported notebook settings.", flush=True)
    return True

async def wait_for_saved_source(page, user, path):
    """A settings reload can discard an imported editor buffer. Verify the private saved draft first."""
    with open(path) as file:
        expected = json.load(file)
    def sources(nb):
        return [("".join(c.get("source", [])) if isinstance(c.get("source"), list) else c.get("source", "")).replace("\r\n", "\n").strip() for c in nb.get("cells", [])]
    target = sources(expected)
    cookies = {c["name"]: c["value"] for c in await page.context.cookies("https://www.kaggle.com/")}
    headers = {"x-xsrf-token": cookies.get("XSRF-TOKEN", ""), "content-type": "application/json"}
    response = await page.request.post("https://www.kaggle.com/api/i/kernels.KernelsService/GetKernel", headers=headers, data=json.dumps({"username": user, "slug": NAME}))
    if response.status != 200:
        raise RuntimeError("Could not verify notebook identity")
    kernel_id = (await response.json())["id"]
    async def saved():
        try:
            blob = observed_draft(page, kernel_id)["draft"]["blob"]
            response = await page.request.get(blob["sourceUrl"])
            return response.status == 200 and sources(await response.json()) == target
        except Exception:
            return False
    await page.expose_function("vibeSavedSource", saved)
    # No locator exposes whether the imported buffer reached the saved draft.
    await page.wait_for_function("async () => await window.vibeSavedSource()", polling=5000, timeout=60000)
    print("Full worker source verified in saved notebook.", flush=True)

async def save_prepared_source(page, user, path):
    """Save through the editor's authenticated service; never submit invented settings fields."""
    cookies = {c["name"]: c["value"] for c in await page.context.cookies("https://www.kaggle.com/")}
    headers = {"x-xsrf-token": cookies.get("XSRF-TOKEN", ""), "content-type": "application/json"}
    async def rpc(service, method, body):
        response = await page.request.post("https://www.kaggle.com/api/i/" + service + "/" + method, headers=headers, data=json.dumps(body))
        if response.status != 200: raise RuntimeError("Notebook service rejected " + method)
        return await response.json()
    kernel = await rpc("kernels.KernelsService", "GetKernel", {"username": user, "slug": NAME})
    if kernel.get("isPrivate") is not True:
        raise RuntimeError("Worker notebooks must be private before source is saved")
    state = observed_draft(page, kernel["id"])
    if state.get("status") in {"RUNNING", "STARTING", "QUEUED"} or state.get("session_id"):
        raise RuntimeError("A running notebook is not edited during setup")
    with open(path, "rb") as file: source = file.read()
    upload = await rpc("blobs.BlobService", "StartBlobUpload", {"bucket": "KERNEL_BLOB", "name": "__notebook__.ipynb", "contentLength": str(len(source)), "contentType": "", "lastUpdateTime": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")})
    url = upload["createUrl"]
    if not url.startswith("https://") or not (urlsplit(url).hostname or "").endswith((".googleapis.com", ".kaggleusercontent.com", ".googleusercontent.com")):
        raise RuntimeError("Unsupported notebook upload address")
    response = await page.request.put(url, data=source)
    if response.status != 200: raise RuntimeError("Notebook source upload failed")
    draft = state["draft"]
    await rpc("kernels.KernelsService", "UpdateKernelDraft", {"kernelId": kernel["id"], "sequence": draft["sequence"], "settings": draft["blob"]["settings"], "sourceToken": upload["token"]})
    print("Worker source saved through the authenticated notebook service.", flush=True)

async def setup(pw, slot, user, path, source_only=False):
    phase = "open notebook"
    p = None
    raw = cookie_for(user)
    if not raw:
        print(f"slot {slot}: no saved session", flush=True); return False
    b = await pw.chromium.launch()
    try:
        c = await b.new_context(viewport={"width": 1280, "height": 1800})
        await c.add_cookies(normalize_cookies(json.loads(raw)))
        p = await c.new_page(); p.set_default_timeout(30000)
        p._vibe_session = observe_session(p)
        if source_only:
            phase = "verify account"
            await p.goto("https://www.kaggle.com/me", wait_until="domcontentloaded")
            await expect(p).to_have_url(re.compile(r"/" + re.escape(user) + r"(?:\?|$)", re.I))
            await p.goto(f"https://www.kaggle.com/code/{user}/{NAME}/edit", wait_until="domcontentloaded")
            await expect(p.get_by_role("button", name="Run All", exact=True)).to_be_visible(timeout=120000)
            phase = "save prepared source"
            await save_prepared_source(p, user, path)
            await p.goto(f"https://www.kaggle.com/code/{user}/{NAME}/edit", wait_until="domcontentloaded")
            phase = "verify saved source"
            await wait_for_saved_source(p, user, path)
            print(f"slot {slot} {user}: private worker source verified", flush=True)
            return True
        r = await p.goto(f"https://www.kaggle.com/code/{user}/{NAME}/edit", wait_until="domcontentloaded")
        if "/account/login" in p.url:
            print(f"slot {slot}: session rejected", flush=True); return False
        created = r is None or r.status == 404 or "can't find" in (await p.locator("body").inner_text())
        if created:
            await p.goto("https://www.kaggle.com/code/new", wait_until="domcontentloaded")
        ra = p.get_by_role("button", name="Run All").first
        phase = "wait initial editor"
        await expect(ra).to_be_enabled(timeout=120000)
        await expect(p.get_by_role("button", name=re.compile(r"Editor\s+Loading", re.I))).to_have_count(0)
        phase = "import notebook"
        await p.get_by_role("button", name="File", exact=True).first.click()
        await p.get_by_role("menuitem", name="Import Notebook").click()
        await p.locator("input[type=file]").last.set_input_files(path)
        await expect(p.get_by_role("button", name="Import", exact=True)).to_be_enabled()
        await p.get_by_role("button", name="Import", exact=True).click()
        await expect(p.get_by_role("heading", name="Import notebook")).not_to_be_visible(timeout=240000)
        phase = "confirm imported settings"
        await confirm_import_settings(p)
        phase = "wait imported editor"
        if created:
            phase = "rename notebook"
            title = p.get_by_role("textbox", name=re.compile("^Title"))
            await expect(title).to_be_visible()
            await title.fill(NAME); await title.press("Enter")
            await expect(p).to_have_url(re.compile(r"/code/" + re.escape(user) + "/" + NAME + "/edit"))
        phase = "verify imported source saved"
        await save_prepared_source(p, user, path)
        await p.goto(f"https://www.kaggle.com/code/{user}/{NAME}/edit", wait_until="domcontentloaded")
        await expect(ra).to_be_enabled(timeout=120000)
        await expect(p.get_by_role("button", name=re.compile(r"Editor\s+Loading", re.I))).to_have_count(0)
        await wait_for_saved_source(p, user, path)
        phase = "select GPU"
        await p.get_by_role("button", name="Settings", exact=True).first.click()
        await p.get_by_role("menuitem", name="Accelerator").click()
        await p.get_by_role("menuitem", name="GPU T4 x2").click()
        await confirm_dialog(p)
        phase = "enable Internet"
        internet = await ensure_internet(p)
        phase = "verify saved notebook"
        await p.goto(f"https://www.kaggle.com/code/{user}/{NAME}/edit", wait_until="domcontentloaded")
        await expect(p.get_by_role("button", name="Run All").first).to_be_visible(timeout=90000)
        ok = f"/code/{user}/{NAME}" in p.url
        print(f"slot {slot} {user}: notebook {'ready' if ok else 'MISSING'}, internet {'on' if internet else 'unconfirmed'}", flush=True)
        return ok
    except Exception as e:
        print(f"slot {slot} {user}: failed at {phase} ({type(e).__name__})", flush=True)
        if p is not None:
            # Never dump notebook cells or token-bearing URLs. Only editor chrome explains this failure.
            for name in ("Run All", "File", "Import", "Settings"):
                button = p.get_by_role("button", name=name, exact=True)
                try:
                    print(f"{name}: count={await button.count()}, enabled={await button.first.is_enabled() if await button.count() else False}", flush=True)
                except Exception:
                    pass
            try:
                print("Import dialog visible:", await p.get_by_role("heading", name="Import notebook").is_visible(), flush=True)
            except Exception:
                pass
        return False
    finally:
        await b.close()

async def main():
    results = []
    args = [arg for arg in sys.argv[1:] if arg != "--source-only"]
    source_only = "--source-only" in sys.argv
    async with async_playwright() as pw:
        for i, arg in enumerate(args):
            slot, user, path = arg.split(":", 2)
            if i: await asyncio.sleep(random.uniform(150, 240))
            results.append(await setup(pw, slot, user, path, source_only))
    if not all(results):
        raise SystemExit(1)

if __name__ == "__main__":
    asyncio.run(main())
