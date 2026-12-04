"""Second demo app - adds a third ground-truth category beyond "used" /
"never imported": a package that IS imported but never actually called.

- jinja2: imported and called (Template(...).render(...)) -> reachable
- werkzeug: imported at the top but never used anywhere -> not reachable,
  even though is_imported is True (tests that the Context Locator's
  is_imported/is_called distinction, not just "was it imported", drives the
  ground truth here). Chosen over a C-extension-wrapping package on purpose:
  werkzeug is pure Python, so none of its code runs just from `import
  werkzeug` - unlike e.g. `cryptography`, which bundles OpenSSL that loads at
  import time, making "imported but not called" genuinely ambiguous for that
  kind of package (see README's evaluation section for that finding).
- urllib3: listed in requirements.txt but never imported at all -> not reachable
  (same category as flask in demo_vulnerable_repo)
"""

import jinja2
# werkzeug is intentionally unused - see module docstring
import werkzeug


def render_greeting(name: str) -> str:
    template = jinja2.Template("Hello {{ name }}")
    return template.render(name=name)
