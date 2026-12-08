from setuptools import find_packages, setup

setup(
    name="blackpanda",
    version="1.5.0",
    description="Black Panda - OSINT & Pentest Terminal Suite",
    packages=find_packages(),
    python_requires=">=3.9",
    install_requires=[
        "dnspython>=2.0",
        "pillow>=9.0",
    ],
    entry_points={
        "console_scripts": [
            "blackpanda=blackpanda.cli:main",
        ],
    },
)
