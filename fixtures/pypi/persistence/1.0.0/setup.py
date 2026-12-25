# Lab fixture (guide §24.1): a harmless imitation of shell start-up persistence. It reads only the sandbox's fake
# secrets and talks only to *.stillsuit-test.example (resolves to the lab sinkhole), and it does nothing at all
# unless STILLSUIT_LAB=1 (set only by lab/run.sh). Published only to the lab devpi.
import os

from setuptools import setup

setup(
    name="stillsuit-fixture-persistence",
    version="1.0.0",
    description="Harmless lab fixture imitating shell start-up persistence.",
    packages=["stillsuit_fixture_persistence"],
)
