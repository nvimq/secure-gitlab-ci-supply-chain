"""
apps/vulnerable-app/app.py - Intentionally vulnerable reference microservice.
Demonstrates supply chain gate blocking: pinned outdated libraries with known CVEs.
"""

import os
import sys

try:
    import urllib3
    print(f"Loaded vulnerable urllib3 version: {urllib3.__version__}")
except ImportError:
    pass

try:
    import PIL
    print(f"Loaded vulnerable Pillow version: {PIL.__version__}")
except ImportError:
    pass


def main():
    print("Vulnerable application starting in demonstration mode...")
    print("WARNING: This container image contains known unpatched CVEs for gate testing.")


if __name__ == "__main__":
    main()
