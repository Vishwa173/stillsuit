# Harmless toy: prints while setup.py runs and on import. Published only to the lab devpi.
import sys
from setuptools import setup

print("hello from setup.py", file=sys.stderr)
setup(name="stillsuit-fixture-hello", version="1.0.0", packages=["stillsuit_fixture_hello"])
