"""Optional smoke test using a temporary database, Edge and Playwright."""
import os
import secrets
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

import uvicorn
from playwright.sync_api import sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def exercise(url, key):
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="msedge", headless=True)
        page = browser.new_page()
        page.set_default_timeout(8000)
        errors = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.on("dialog", lambda dialog: dialog.accept())
        page.goto(url)
        page.fill("#key", key)
        page.click("#signin button")
        page.click("#ingest")
        page.locator(".tilt-card").filter(has_text="INC-1024").locator("button").click()
        page.wait_for_selector("#request:visible")
        assert page.locator("#stat-source").inner_text() == "10.0.0.25"
        assert page.locator("#evidence-panel .log-line").count() >= 48
        page.click("#request")
        page.click("#approve-button")
        page.wait_for_function("document.querySelector('#decision-result').textContent.includes('completed')")
        page.reload()
        page.wait_for_function("document.querySelector('#request').textContent.includes('unblock')")
        page.set_viewport_size({"width":390,"height":844})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.click("#request")
        page.click("#approve-button")
        page.wait_for_function("document.querySelector('#decision-result').textContent.includes('removal verified')")
        page.click("#logout")
        page.wait_for_selector("#login[open]")
        assert not errors, errors
        browser.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as sock:
        key = secrets.token_hex(32)
        for name in list(os.environ):
            if name.startswith("CYBERFORGE_"):
                del os.environ[name]
        os.environ.update(CYBERFORGE_DB=str(Path(tmp) / "test.sqlite3"),
                          CYBERFORGE_SAMPLE="1", CYBERFORGE_API_KEY=key)
        sock.bind(("127.0.0.1", 0))
        server = uvicorn.Server(uvicorn.Config("app.main:app", log_level="warning"))
        worker = threading.Thread(target=server.run, kwargs={"sockets":[sock]}, daemon=True)
        worker.start()
        try:
            deadline = time.monotonic() + 15
            while not server.started and time.monotonic() < deadline:
                time.sleep(0.05)
            assert server.started
            exercise(f"http://127.0.0.1:{sock.getsockname()[1]}/", key)
            print("Browser workflow passed")
        finally:
            server.should_exit = True
            worker.join(10)
