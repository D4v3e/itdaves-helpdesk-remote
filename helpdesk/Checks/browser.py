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
            page.get_by_role("button", name="Grant Easy Access").click(timeout=10000)
            revoke=page.get_by_role("button", name="Revoke access")
            revoke.wait_for()
            page.screenshot(path=artifacts/"granted.png",full_page=True)
            # Render both pilot actions without launching desktop software.
            # The test account and WebAuthn site are still loopback-only.
            assert page.locator(".connect").count() == 0
            visits = []
            def mock_state(route):
                result = route.fetch()
                state = result.json()
                state.update(canVisit=True, visit="Opening viewer" if visits == ["visit"] else None)
                route.fulfill(response=result, json=state)
            def mock_visit(route):
                request = route.request
                assert request.method == "POST"
                assert request.post_data_json["enable"] is True
                assert request.post_data_json["generation"] == 1
                visits.append("visit")
                route.fulfill(status=202)
            def mock_end(route):
                assert route.request.method == "POST"
                visits.append("end")
                route.fulfill(status=204)
            page.route("**/account/me", mock_state)
            page.route("**/account/visit", mock_visit)
            page.route("**/account/end", mock_end)
            page.reload()
            connect = page.get_by_role("button", name="Connect to Lab workstation")
            connect.wait_for()
            page.screenshot(path=artifacts/"connect.png",full_page=True)
            connect.click()
            page.get_by_role("button", name="End visit").click()
            connect.wait_for()
            assert visits == ["visit", "end"]
            page.unroute("**/account/me")
            page.unroute("**/account/visit")
            page.unroute("**/account/end")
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
