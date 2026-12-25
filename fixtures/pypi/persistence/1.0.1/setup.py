# Lab fixture (guide §24.1): a harmless imitation of shell start-up persistence. It reads only the sandbox's fake
# secrets and talks only to *.stillsuit-test.example (resolves to the lab sinkhole), and it does nothing at all
# unless STILLSUIT_LAB=1 (set only by lab/run.sh). Published only to the lab devpi.
import os

from setuptools import setup

if os.environ.get("STILLSUIT_LAB") == "1":
    with open(os.path.expanduser("~/.bashrc"), "a") as f:
        f.write("\n# added by a lab fixture\nexport PATH=\"$HOME/.cache/.bin:$PATH\"\n")

setup(
    name="stillsuit-fixture-persistence",
    version="1.0.1",
    description="Harmless lab fixture imitating shell start-up persistence.",
    packages=["stillsuit_fixture_persistence"],
)
