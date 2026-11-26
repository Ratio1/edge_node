"""Exposure catalog, code side (RM-283): the node's own definition of each finding that is not a CVE.

A row describes a finding (title, severity, CWE, remediation) and holds no request, path or payload. The probe keeps
the check. `cve_db.exposure` reads the row from the generated database (`exposure` table, schema 1.0.2) and falls back
to the definition here; these rows mirror redmesh-vulndb `exposure.toml`, and `test_exposure_catalog` checks parity.
"""

import re
from collections import namedtuple

ExposureRow = namedtuple("ExposureRow", ("id", "product", "title", "severity", "cwe", "remediation"))

_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_SLUG = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
_CWE = re.compile(r"CWE-\d+")


def _text(value):
  return isinstance(value, str) and value.strip() != ""


def row_problems(row):
  """The builder's row rules (redmesh-vulndb `exposure_problems`) for the shipped fields; [] for a valid row."""
  problems = []
  eid, product = row.id, row.product
  if not (_text(product) and isinstance(eid, str) and eid.startswith(f"EXP-{product}-")
          and _SLUG.fullmatch(eid[len(f"EXP-{product}-"):])):
    problems.append("id: want EXP-<product>-<slug>")
  if not _text(row.title) or "{" in row.title or not any(c.isalnum() for c in row.title):
    problems.append("title: fixed text with a letter or digit and no '{'")
  if row.severity not in _SEVERITIES:
    problems.append("severity")
  if row.cwe is not None and not (isinstance(row.cwe, str) and _CWE.fullmatch(row.cwe)):
    problems.append("cwe: want CWE-<n>")
  if not _text(row.remediation):
    problems.append("remediation missing")
  return problems


CODE_EXPOSURES = (
  ExposureRow("EXP-any-backup-file", "any",
              "Backup file readable from the web root",
              "MEDIUM", "CWE-530",
              "Remove backup and archive files from the web root and deny such extensions in the web server configuration."),
  ExposureRow("EXP-cockpit-login-os-leak", "cockpit",
              "Cockpit login page discloses the host operating system",
              "LOW", "CWE-200",
              "Make Cockpit listen on a management address only, or restrict its port to administration networks."),
  ExposureRow("EXP-jupyter_server-kernels-noauth", "jupyter_server",
              "Jupyter Server lists running kernels with no token",
              "CRITICAL", "CWE-306",
              "Enable token or password authentication (do not set an empty token) and do not expose Jupyter Server to "
              "untrusted networks."),
  ExposureRow("EXP-jupyter_server-status-noauth", "jupyter_server",
              "Jupyter Server API answers with no token",
              "CRITICAL", "CWE-306",
              "Enable token or password authentication (do not set an empty token) and do not expose Jupyter Server to "
              "untrusted networks."),
  ExposureRow("EXP-laravel_ignition-debug-trace", "laravel_ignition",
              "Laravel debug mode returns stack traces in error responses",
              "HIGH", "CWE-489",
              "Set APP_DEBUG=false in production and do not install the Ignition debug package in production."),
  ExposureRow("EXP-mailpit-info-noauth", "mailpit",
              "Mailpit answers with no login",
              "HIGH", "CWE-306",
              "Set a UI password file (--ui-auth-file) or bind Mailpit to a loopback or private interface only."),
  ExposureRow("EXP-nginx-alias-traversal", "nginx",
              "nginx alias path traversal (off-by-slash)",
              "HIGH", "CWE-22",
              "End the location prefix with a slash when its alias ends with one, or use root in place of alias."),
  ExposureRow("EXP-odoo-db-list-open", "odoo",
              "Odoo database list is exposed",
              "LOW", "CWE-200",
              "Set list_db = False and a dbfilter that matches one database per host name."),
  ExposureRow("EXP-odoo-db-manager-open", "odoo",
              "Odoo database manager is not protected by a master password",
              "CRITICAL", "CWE-306",
              "Set a strong master password (admin_passwd) and set list_db = False to block the database management "
              "screens."),
  ExposureRow("EXP-odoo-direct-port-open", "odoo",
              "Odoo service port is reachable without the reverse proxy",
              "MEDIUM", "CWE-668",
              "Bind Odoo to the loopback interface or firewall its port so only the reverse proxy reaches it."),
  ExposureRow("EXP-roundcube-installer-exposed", "roundcube",
              "Roundcube installer is reachable",
              "HIGH", "CWE-306",
              "Remove the installer from the web server after installation."),
  ExposureRow("EXP-seaweedfs-list-buckets-anon", "seaweedfs",
              "SeaweedFS S3 API lists buckets with no credentials",
              "MEDIUM", "CWE-200",
              "Configure S3 identities with access keys (-s3.config) so that anonymous requests cannot list buckets, "
              "and do not expose the S3 port to untrusted networks."),
  ExposureRow("EXP-seaweedfs-master-status", "seaweedfs",
              "SeaweedFS master status answers with no login",
              "MEDIUM", "CWE-306",
              "Set jwt.signing.key in security.toml on the master and volume servers and restrict the master port to "
              "the cluster network."),
  ExposureRow("EXP-streamlit-host-config", "streamlit",
              "Streamlit app answers with no login",
              "LOW", None,
              "If the app is not meant to be public, put it behind authentication (Streamlit OIDC login or an "
              "authenticating proxy)."),
  ExposureRow("EXP-wordpress-author-enum", "wordpress",
              "WordPress user names enumerable through author archives",
              "LOW", "CWE-204",
              "Block author-archive enumeration for anonymous users and use display names that differ from login names."),
  ExposureRow("EXP-wordpress-debug-log", "wordpress",
              "WordPress debug log is readable",
              "MEDIUM", "CWE-538",
              "Turn off WP_DEBUG_LOG in production or log outside the web root, and delete the existing debug.log."),
)
CODE_EXPOSURE_BY_ID = {row.id: row for row in CODE_EXPOSURES}
