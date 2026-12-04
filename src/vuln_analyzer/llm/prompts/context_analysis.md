You are assisting with vulnerability remediation triage. A security scanner has
already confirmed, with certainty, that the following CVE affects a package used
in this codebase. Do NOT question or re-derive whether the CVE itself is real -
that determination is already settled by the scanner's database lookup.

Your job is ONLY to judge, from the evidence below, whether this vulnerability is
realistically reachable in THIS codebase, and to write a short human-readable
rationale and remediation suggestion.

## Confirmed vulnerability (from scanner database)
- CVE ID: {cve_id}
- Package: {package}
- Installed version: {installed_version}
- Fixed version: {fixed_version}
- Description: {description}

## Static usage evidence from this repo
- Is the package imported anywhere in this repo? {is_imported}
- Matching import/usage lines found:
{snippets}

## What to do

Based only on the evidence above, decide whether this vulnerability is
reachable in practice. Do not assume code you have not been shown, and do not
infer reachability from what this *kind* of package is typically used for
(e.g. "this looks like a web app, so it probably parses requests somewhere").
If the only evidence is an import with no call to the package shown anywhere,
treat it as not reachable UNLESS the vulnerability description itself says the
vulnerable code runs merely from importing or loading the package (for
example, a native/compiled dependency that executes at import time) - in that
specific case, explain in the rationale why import alone is enough.

Then reply with
ONLY a JSON object in exactly this shape - no prose outside the JSON. The
"rationale" and "suggested_action" values must be valid JSON strings: when you
quote code, identifiers, or literal text inside them, use single quotes
('like this') instead of double quotes, and escape any double quote you do
use (\") so the JSON stays parseable.

{{
  "is_reachable": true or false,
  "confidence": "high" | "medium" | "low",
  "rationale": "1-3 sentences explaining the reachability judgement",
  "suggested_action": "concrete remediation text, e.g. 'Upgrade {package} to {fixed_version}.' This is advisory text only - do not phrase it as a command to run."
}}
