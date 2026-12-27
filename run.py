"""Launch Composight and retain actionable startup diagnostics."""
import logging
import socket
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

import uvicorn

ROOT = Path(__file__).resolve().parent
URL = None

def open_when_ready(url):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for _ in range(100):
        try:
            with opener.open(url, timeout=1) as response:
                if response.status == 200:
                    print(f"Ready. Open {url}", flush=True)
                    if "--no-browser" not in sys.argv:
                        webbrowser.open(url)
                    return
        except OSError:
            time.sleep(.2)
    print(f"The browser could not connect. Open {url} manually and inspect startup.log.", flush=True)

if __name__ == "__main__":
    try:
        # Retain the bound socket until Uvicorn takes ownership.
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(("127.0.0.1", 8765))
        except OSError:
            sock.bind(("127.0.0.1", 0))
        sock.listen(128)
        sock.setblocking(False)
        port = sock.getsockname()[1]
        URL = f"http://127.0.0.1:{port}/"
        (ROOT / "server-url.txt").write_text(URL, encoding="utf-8")
        print(f"Composight address: {URL}", flush=True)
        print("Keep this window open while using Composight.", flush=True)
        threading.Thread(target=open_when_ready, args=(URL,), daemon=True).start()
        # Resolve the application from this directory even when launched elsewhere.
        sys.path.insert(0,str(ROOT))
        from app import app
        config = uvicorn.Config(app, access_log=False)
        uvicorn.Server(config).run(sockets=[sock])
    except Exception:
        logging.basicConfig(filename=ROOT / "startup.log", level=logging.ERROR)
        logging.exception("Composight startup failed")
        raise
