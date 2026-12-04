"""Second demo app - adds a third ground-truth category beyond "used" /
"never imported": a package that IS imported but never actually called.

- jinja2: imported and called (Template(...).render(...)) -> reachable
- cryptography: imported at the top but never used anywhere -> not reachable,
  even though is_imported is True (tests that the Context Locator's
  is_imported/is_called distinction, not just "was it imported", drives the
  ground truth here)
- urllib3: listed in requirements.txt but never imported at all -> not reachable
  (same category as flask in demo_vulnerable_repo)
"""

import jinja2
# cryptography is intentionally unused - see module docstring
import cryptography


def render_greeting(name: str) -> str:
    template = jinja2.Template("Hello {{ name }}")
    return template.render(name=name)
