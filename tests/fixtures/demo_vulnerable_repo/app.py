"""Tiny demo app used as ground truth for the Context Locator / precision-recall eval.

Deliberately uses `requests` (vulnerable, reachable) but never touches `flask`
(vulnerable per requirements.txt, but unreachable - just an unused dependency).
"""

import requests


def fetch_status(url: str) -> int:
    response = requests.get(url)
    return response.status_code
