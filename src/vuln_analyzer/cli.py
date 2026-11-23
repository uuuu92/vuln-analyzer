"""Entry point: scan a target repo and produce a ranked vulnerability report."""

import argparse


def main() -> None:
    parser = argparse.ArgumentParser(
        description="AI-assisted vulnerability analysis and remediation ranking."
    )
    parser.add_argument("target", help="Path to the local git repo to scan")
    parser.add_argument(
        "-o", "--output", default="report.md", help="Where to write the Markdown report"
    )
    args = parser.parse_args()
    raise NotImplementedError(f"Pipeline not wired up yet (target={args.target!r})")


if __name__ == "__main__":
    main()
