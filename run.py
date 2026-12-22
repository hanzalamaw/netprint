"""Start NetPrint:  python run.py   (opens http://localhost:8000)"""
import threading
import webbrowser

import uvicorn

if __name__ == "__main__":
    threading.Timer(1.2, lambda: webbrowser.open("http://localhost:8000")).start()
    uvicorn.run("server:app", host="127.0.0.1", port=8000, log_level="warning")
