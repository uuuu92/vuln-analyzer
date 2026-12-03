"""Unit tests for the Context Locator (import/usage detection)."""

from pathlib import Path

from vuln_analyzer.context.code_locator import locate_usage

DEMO_REPO = Path(__file__).parent / "fixtures" / "demo_vulnerable_repo"


def test_requests_is_imported_and_called_in_demo_repo():
    context = locate_usage(str(DEMO_REPO), "requests")
    assert context.is_imported is True
    assert context.is_called is True
    assert context.snippets


def test_flask_is_installed_but_never_used_in_demo_repo():
    """flask is a real dependency (requirements.txt) but no source file touches it -
    this is the ground-truth "vulnerable but unreachable" case for the precision/recall eval."""
    context = locate_usage(str(DEMO_REPO), "flask")
    assert context.is_imported is False
    assert context.is_called is False
    assert context.snippets == []


def test_python_from_import_with_alias_is_detected_as_called(tmp_path):
    (tmp_path / "app.py").write_text("from flask import Flask as App\n\napp = App(__name__)\n")
    context = locate_usage(str(tmp_path), "flask")
    assert context.is_imported is True
    assert context.is_called is True


def test_python_import_without_subsequent_usage_is_imported_but_not_called(tmp_path):
    (tmp_path / "app.py").write_text("import flask\n")
    context = locate_usage(str(tmp_path), "flask")
    assert context.is_imported is True
    assert context.is_called is False


def test_js_require_is_detected_as_called(tmp_path):
    (tmp_path / "index.js").write_text("const axios = require('axios')\naxios.get('/x')\n")
    context = locate_usage(str(tmp_path), "axios")
    assert context.is_imported is True
    assert context.is_called is True


def test_unrelated_package_is_not_imported(tmp_path):
    (tmp_path / "app.py").write_text("import os\nos.getcwd()\n")
    context = locate_usage(str(tmp_path), "requests")
    assert context.is_imported is False
    assert context.is_called is False
