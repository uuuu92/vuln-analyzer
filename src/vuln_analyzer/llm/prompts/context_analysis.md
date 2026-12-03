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

Based only on the evidence above (do not assume code you have not been shown),
decide whether this vulnerability is reachable in practice, then reply with
ONLY a JSON object in exactly this shape - no prose outside the JSON:

{{
  "is_reachable": true or false,
  "confidence": "high" | "medium" | "low",
  "rationale": "1-3 sentences explaining the reachability judgement",
  "suggested_action": "concrete remediation text, e.g. 'Upgrade {package} to {fixed_version}.' This is advisory text only - do not phrase it as a command to run."
}}
