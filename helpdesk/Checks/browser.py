"""Use a fresh isolated Edge context with its built-in WebAuthn simulator. No physical authenticator."""
from pathlib import Path
import subprocess
import tempfile
import shutil
from playwright.sync_api import sync_playwright

home = Path(__file__).resolve().parents[1]
artifacts = home / "artifacts"
with tempfile.TemporaryDirectory(prefix="itd-browser-") as tmp:
    # Run the test host only. Never touch the owner's account database.
    project = artifacts / "ui-check"
    shutil.copytree(artifacts/"portal"/"wwwroot",project/"wwwroot",dirs_exist_ok=True)
    child = subprocess.Popen([str(project/"Checks.exe"), "--ui", tmp], cwd=project,
                             stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
    try:
        setup=child.stdout.readline().strip()
        assert len(setup)==32
        with sync_playwright() as p:
            browser=p.chromium.launch(channel="msedge",headless=True,chromium_sandbox=True)
            ctx=browser.new_context(viewport={"width":1280,"height":800})
            page=ctx.new_page()
            page.set_default_timeout(8500)
            cdp=ctx.new_cdp_session(page)
            cdp.send("WebAuthn.enable")
            cdp.send("WebAuthn.addVirtualAuthenticator",{"options":{"protocol":"ctap2","transport":"internal",
              "hasResidentKey":True,"hasUserVerification":True,"isUserVerified":True,"automaticPresenceSimulation":True}})
            page.goto("http://localhost:48739/")
            page.locator("#code").wait_for()
            page.screenshot(path=artifacts/"setup.png")
            page.fill("#code",setup)
            page.click("#go")
            page.locator("#logout").wait_for()
            assert page.text_content("#owner") == "Signed in · Dave"
            page.locator("#logout").click()
            page.get_by_role("button", name="Sign in").wait_for()
            page.screenshot(path=artifacts/"signin.png")
            page.click("#go")
            page.locator("#logout").wait_for()
            assert page.get_by_text("No computers enrolled yet",exact=False).is_visible()
            page.screenshot(path=artifacts/"account.png")
            child.stdin.write("computer\n")
            child.stdin.flush()
            assert child.stdout.readline().strip()=="verified"
            page.reload()
            page.get_by_role("button", name="Grant Easy Access").click()
            revoke=page.get_by_role("button", name="Revoke access")
            revoke.wait_for()
            page.screenshot(path=artifacts/"granted.png",full_page=True)
            revoke.click()
            page.get_by_role("button", name="Grant Easy Access").wait_for()
            page.reload()
            page.get_by_text("Grant revoked",exact=False).wait_for()
            page.screenshot(path=artifacts/"revoked.png",full_page=True)
            page.set_viewport_size({"width":360,"height":740})
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            page.click("#logout")
            page.get_by_role("button", name="Sign in").wait_for()
            browser.close()
            print("Edge verified setup, passkey login, registration, grant, revocation, mobile width and logout with test identities")
    finally:
        if child.poll() is None:
            child.communicate(input="\n",timeout=15)
