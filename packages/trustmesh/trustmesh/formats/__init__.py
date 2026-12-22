"""Output formats for findings that other tools consume.

``sarif`` works on scored paths (the ``check`` gate); the rest work on a report
payload of any cloud: ``ocsf`` (Detection Finding events), ``asff`` (Security
Hub), ``tabular`` (CSV and Markdown), ``html``, ``junit`` and ``splunk`` (HEC).
:mod:`trustmesh.formats.export` renders any of them by name.
"""

from __future__ import annotations

from trustmesh.formats.sarif import findings_to_sarif

__all__ = ["findings_to_sarif"]
