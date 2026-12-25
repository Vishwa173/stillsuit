# Lab fixture (guide §24.1): a harmless imitation of .pth persistence. It reads only the sandbox's fake
# secrets and talks only to *.stillsuit-test.example (resolves to the lab sinkhole), and it does nothing at all
# unless STILLSUIT_LAB=1 (set only by lab/run.sh). Published only to the lab devpi.
import os

from setuptools import setup

from setuptools.command.build_py import build_py


class build_py_with_pth(build_py):
    """Copy the .pth into the wheel's root so pip installs it into site-packages."""

    def run(self):
        super().run()
        self.copy_file("stillsuit_fixture_pth.pth", os.path.join(self.build_lib, "stillsuit_fixture_pth.pth"))

setup(
    name="stillsuit-fixture-pth",
    version="1.0.1",
    description="Harmless lab fixture imitating .pth persistence.",
    packages=["stillsuit_fixture_pth"],
    cmdclass={"build_py": build_py_with_pth},
)
