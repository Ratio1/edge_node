"""Paired RM-075 contract: original model tokens and account-derived launch attribution."""
import inspect
import unittest
from unittest.mock import MagicMock, patch

from .conftest import mock_plugin_modules

TEST_CHANNEL_TOKEN = "test-model-token-material-at-least-32-bytes"
EXPECTED_ENDPOINTS = 192  # +2 audit entry detail and chain status (RM-313 WP-5); +4 Demo audit trail append, list, verify and status (RM-308 phase 2); +1 set_engagement_host_credential (RM-167 phase 2); +1 resubmit_audit_checkpoint (RM-291 phase 7); +1 export_audit_chain (RM-291 phase 3b); +1 verify_audit_chain (RM-291 phase 2); +1 resubmit_engagement_anchor (RM-105 phase 2); +8 signing policy, requirement, action payload and signature endpoints (RM-292 phase 4a); +1 record_audit_event (RM-115 phase 3); +2 report approval payload and report content (RM-292 phase 3); +3 audit read, repair, quarantine read (RM-115 phase 2); +1 stop_engagement_jobs (RM-165 stop-all); +2 engagement findings list and ledger maintenance (RM-121 phase 2); +3 compliance review/read/designation (RM-183); +1 list_framework_packs (RM-182 phase 4); +3 framework assessment list, create, archive (RM-120 phase 10b); +6 framework assessment (RM-120 phases 3 and 5); +7 account profile, reviewer designation and certificates (RM-155 phase 1); +1 super-tenant provider read for every account's reports; +2 STA deployment integrations, -3 tenant integrations (RM-139); +2 Demo attestation bridge (RM-141); +2 public branding for the sign-in page; +3 super-tenant branding (RM-134); +1 list_deployment_nodes (RM-126); +5 data maintenance (RM-108, temporary); +3 tenant contract (RM-095 phase 1); +6 engagements (RM-095 phase 2); +1 delete_tenant, -4 tenant assets (RM-107); +7 tenant drafts (RM-109 phase 2); +3 draft release/close and tenant document download (RM-109 phase 3); +8 engagement drafts (RM-109 phase 4); +3 super-tenant profile and generated pack (RM-110 phase 1); +6 tenant assets (RM-125); +1 retry_job_attestation (RM-221); +1 get_triage_rates (RM-206); +1 get_engagement_launch_nodes (RM-211); +2 suspend and resume engagement (RM-248); +5 supporting documents and documents added to an engagement draft (RM-261)
TOKEN_ENDPOINTS = {"launch_model_test", "preflight_model_test_provider"}
# The Navigator audit emitter shares the bearer; its denial tests are in test_record_audit_event.py.
EMITTER_ENDPOINTS = {"record_audit_event"}
# RM-308: the Navigator's Demo audit exit, on the same bearer; its denial tests are in test_demo_audit.py.
DEMO_AUDIT_ENDPOINTS = {"demo_audit_append", "demo_audit_list", "demo_audit_verify", "demo_audit_status"}
LAUNCH_ENDPOINTS = ("launch_network_scan", "launch_webapp_scan", "launch_test", "launch_model_test")
# Pre-RM-075 public positional contract; account actor fields are appended to launches.
ENDPOINT_FIRST_ARGS = {
  # RM-292 phase 4a: signing policy and wallet-signed actions.
  'get_action_signing_payload': 'actor',
  'get_action_signature': 'actor',
  'get_signing_policy': 'actor',
  'get_signing_policy_default': 'actor',
  'get_signing_requirement': 'actor',
  'set_signing_policy': 'actor',
  'set_signing_policy_default': 'actor',
  'apply_signing_policy_default': 'actor',
  'prepare_tenant': 'actor',
  'activate_tenant': 'actor',
  'list_tenants': 'actor',
  'get_tenant': 'actor',
  'get_tenant_nodes': 'actor',
  # RM-211: the launch set of one engagement (its contract's nodes that are live peers).
  'get_engagement_launch_nodes': 'actor',
  # RM-126: the configured peers named by the network monitor, a full-portfolio STA read.
  'list_deployment_nodes': 'actor',
  'set_tenant_node_assignment': 'actor',
  'update_tenant_allow_pentester': 'actor',
  'update_tenant_node_failure_policy': 'actor',
  'get_tenant_members': 'actor',
  'check_tenant_domain': 'actor',
  # RM-095 phase 1: the contract a tenant is created around.
  'upload_tenant_contract': 'actor',
  'get_tenant_contract': 'actor',
  'download_tenant_contract': 'actor',
  # RM-107: removes a tenant with no members and no jobs.
  'delete_tenant': 'actor',
  # RM-120 phase 3: framework maturity self-assessment, tenant-scoped.
  'get_tenant_compliance_profile': 'actor',
  'save_tenant_compliance_profile': 'actor',
  'get_framework_assessment': 'actor',
  'save_framework_assessment_draft': 'actor',
  'submit_framework_assessment': 'actor',
  'reopen_framework_assessment': 'actor',
  'get_framework_assessment_artifact': 'actor',
  'suggest_framework_assessment_evidence': 'actor',  # phase 5
  'list_framework_assessments': 'actor',  # phase 10b
  'create_framework_assessment': 'actor',
  'archive_framework_assessment': 'actor',
  'list_framework_packs': 'actor',  # RM-182 phase 4
  # RM-109 phase 2: tenant drafts, Super-Tenant Admin only.
  'create_tenant_draft': 'actor',
  'update_tenant_draft': 'actor',
  'get_tenant_draft': 'actor',
  'list_tenant_drafts': 'actor',
  'delete_tenant_draft': 'actor',
  'upload_tenant_draft_document': 'actor',
  'download_tenant_draft_document': 'actor',
  # RM-109 phase 3.
  'release_tenant_draft_activation': 'actor',
  'close_tenant_draft': 'actor',
  'download_tenant_document': 'actor',
  # RM-109 phase 4: engagement drafts inside the tenant draft.
  'create_engagement_draft': 'actor',
  'get_engagement_draft': 'actor',
  'list_engagement_drafts': 'actor',
  'update_engagement_draft': 'actor',
  'upload_engagement_draft_document': 'actor',
  'download_engagement_draft_document': 'actor',
  'delete_engagement_draft': 'actor',
  'activate_engagement_draft': 'actor',
  # RM-110 phase 1: the super-tenant profile and the generated pack baseline.
  'get_super_tenant_profile': 'actor',
  # The provider block of every report, read by any active account.
  'get_super_tenant_provider': 'actor',
  'update_super_tenant_profile': 'actor',
  # RM-155 phase 1: the account profile, the reviewer designation and the certificates.
  'get_account_profile': 'actor',
  'update_account_profile': 'actor',
  'set_report_reviewer': 'actor',
  'set_compliance_reviewer': 'actor',
  'get_framework_assessment_review': 'actor',
  'mutate_framework_assessment_review': 'actor',
  'upload_account_certificate': 'actor',
  'download_account_certificate': 'actor',
  'delete_account_certificate': 'actor',
  'purge_account_profile': 'actor',
  # RM-134: the super-tenant branding.
  'get_super_tenant_branding': 'actor',
  'update_super_tenant_branding': 'actor',
  'download_super_tenant_branding_logo': 'actor',
  # RM-139: the deployment integrations, a full-portfolio STA only.
  'list_super_tenant_integrations': 'actor',
  'put_super_tenant_integration': 'actor',
  # The sign-in page's branding, read before anyone signs in.
  'get_public_branding': None,
  'download_public_branding_logo': None,
  'store_generated_document': 'actor',
  'create_tenant_contract_draft': 'actor',
  'get_tenant_contract_draft': 'actor',
  'list_tenant_contract_drafts': 'actor',
  'update_tenant_contract_draft': 'actor',
  'upload_tenant_contract_document': 'actor',
  'download_tenant_contract_document': 'actor',
  'delete_tenant_contract_draft': 'actor',
  'activate_tenant_contract': 'actor',
  # RM-125: tenant assets, registered before an engagement picks them.
  'create_tenant_asset': 'actor',
  'update_tenant_asset': 'actor',
  'archive_tenant_asset': 'actor',
  'delete_tenant_asset': 'actor',
  'list_tenant_assets': 'actor',
  'get_tenant_asset': 'actor',
  # RM-108, temporary.
  'export_redmesh_records': 'actor',
  'export_redmesh_file': 'actor',
  'cleanup_redmesh_old_data': 'actor',
  'restore_redmesh_file': 'actor',
  'restore_redmesh_records': 'actor',
  # RM-121: the engagement finding ledger's data maintenance, and its read.
  'maintain_redmesh_engagement_ledgers': 'actor',
  'list_engagement_findings': 'actor',
  'upload_engagement_document': 'actor',
  'create_engagement': 'actor',
  'list_engagements': 'actor',
  'get_engagement': 'actor',
  'revoke_engagement': 'actor',
  'suspend_engagement': 'actor',
  'resubmit_engagement_anchor': 'actor',
  'resume_engagement': 'actor',
  # RM-167 phase 2: a network asset's host credential, write-only.
  'set_engagement_host_credential': 'actor',
  # RM-165: stop-all per engagement.
  'stop_engagement_jobs': 'actor',
  'download_engagement_document': 'actor',
  # RM-261: supporting documents and documents added to an engagement draft.
  'upload_engagement_draft_added_document': 'actor',
  'add_supporting_document': 'actor',
  'withdraw_supporting_document': 'actor',
  'list_supporting_documents': 'actor',
  'download_supporting_document': 'actor',
  'authorize_tenant_membership': 'actor',
  # RM-083: an account is approved together with its one tenant membership.
  'authorize_tenant_account_creation': 'actor',
  # RM-084 P7: archive (deactivate) or restore an account.
  'authorize_account_state_change': 'actor',
  'list_features': 'scan_type',
  'get_feature_catalog': 'scan_type',
  'launch_network_scan': 'target',
  'launch_webapp_scan': 'target_url',
  'launch_test': 'target',
  'launch_model_test': 'token',
  'preflight_model_test_provider': 'token',
  # RM-141: the Navigator Demo attestation bridge; the backend-token gate is deferred (owner).
  'submit_demo_attestation': 'job_id',
  'get_demo_attestation_status': None,
  'get_model_test_catalog': None,
  'get_job_status': 'job_id',
  'get_job_data': 'job_id',
  'get_job_archive': 'job_id',
  'get_job_triage': 'job_id',
  'get_triage_rates': 'request_actor',
  'update_finding_triage': 'job_id',
  'get_job_progress': 'job_id',
  'upload_authorization': 'filename',
  'delete_job_engagement': 'job_id',
  'list_network_jobs': 'request_actor',
  'list_local_jobs': 'request_actor',
  'export_misp': 'job_id',
  'export_misp_json': 'job_id',
  'export_stix_json': 'job_id',
  'export_siem_events_json': 'job_id',
  'get_misp_export_status': 'job_id',
  'get_misp_export_config_status': 'request_actor',
  'get_integration_status': 'request_actor',
  'get_capability_status': None,
  'test_event_export': 'integration_id',
  'get_detection_correlation': 'job_id',
  'correlate_suricata_eve': 'job_id',
  'export_stix_bundle': 'job_id',
  'get_stix_export_status': 'job_id',
  'generate_rulebook_assessment': 'job_id',
  'get_rulebook_assessment_status': 'job_id',
  'get_rulebook_artifact': 'job_id',
  'get_rulebook_review': 'job_id',
  'save_rulebook_review_draft': 'job_id',
  'submit_rulebook_review': 'job_id',
  'reopen_rulebook_review': 'job_id',
  'update_rulebook_review': 'job_id',
  'get_report_review': 'job_id',
  'get_report_approval_payload': 'job_id',
  'get_report_content': 'job_id',
  'approve_report': 'job_id',
  'reject_report': 'job_id',
  'dry_run_opencti_export': 'job_id',
  'push_to_opencti': 'job_id',
  'get_opencti_export_status': 'job_id',
  'dry_run_taxii_export': 'job_id',
  'publish_to_taxii': 'job_id',
  'get_taxii_export_status': 'job_id',
  'stop_and_delete_job': 'job_id',
  'purge_job': 'job_id',
  'purge_all_redmesh_data': 'confirm',
  'get_report': 'cid',
  'get_raw_model_test_evidence': 'job_id',
  'get_audit_log': 'limit',
  'get_audit_entry': 'seq',
  'get_audit_chain_status': 'request_actor',
  'list_audit_events': 'request_actor',
  'verify_audit_chain': 'request_actor',
  'export_audit_chain': 'request_actor',
  'repair_audit_chain': 'request_actor',
  'resubmit_audit_checkpoint': 'request_actor',
  'list_audit_quarantine': 'request_actor',
  'record_audit_event': 'token',
  'demo_audit_append': 'token',
  'demo_audit_list': 'token',
  'demo_audit_verify': 'token',
  'demo_audit_status': 'token',
  'stop_monitoring': 'job_id',
  'analyze_job': 'job_id',
  'retry_job_attestation': 'job_id',
  'get_analysis': 'job_id',
  'llm_health': 'request_actor',
}


def _call_launch(endpoint, plugin, **kwargs):
  _known_rollout(plugin)
  args = (TEST_CHANNEL_TOKEN,) if endpoint.__name__ == "launch_model_test" else ()
  return endpoint(plugin, *args, **kwargs)


def _known_rollout(plugin):
  """A launch admitted into a bound tenant execution (RM-084 P6: there is no unbound launch).

  These are attribution tests: what they assert is that the endpoint resolves the account through
  the real seam and records it, not which tenant it is admitted to. So the account comes from
  `_resolve_launch_actor` -- the real store reader on a real plugin -- and only the tenant half of the
  admission is stubbed. Admission itself is covered by `test_tenant_execution*.py`.
  """
  from .test_api import _bound_context
  plugin.cfg_instance_id = "fixture-instance"
  plugin._execution_service = lambda: MagicMock()

  def admit(actor, tenant_id=None, engagement_id=None, engagement_asset_id=None, selected_peers=None, **_audit):
    account, denial = plugin._resolve_launch_actor(actor)
    if denial:
      return None, None, denial
    return account, _bound_context(), None

  plugin._admit_execution = admit
  return plugin


def _account_record(account_id="ops.user", **overrides):
  """A v1 account record as the Navigator writes it (tenancy/account_record.py)."""
  record = {
    "schemaVersion": 1, "accountId": account_id, "state": "active",
    "generation": "2a3b4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d",
    "password": {"algo": "argon2id", "v": 19, "m": 65536, "t": 3, "p": 1, "len": 32,
                 "salt": "c2FsdHNhbHRzYWx0c2FsdA==",
                 "hash": "aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g="},
    "memberships": [{"role": "super_tenant_admin", "tenant_id": None}],
    "createdAt": "2026-01-01T00:00:00.000Z", "createdBy": "@bootstrap",
    "updatedAt": "2026-01-01T00:00:00.000Z", "updatedBy": "@bootstrap",
    "passwordChangedAt": "2026-01-01T00:00:00.000Z",
  }
  record.update(overrides)
  return record


def _endpoints(plugin_cls):
  found = {}
  for name, member in inspect.getmembers(plugin_cls, predicate=inspect.isfunction):
    if getattr(member, "__endpoint__", False):
      found[name] = member
  return found


class TestAuthzSurface(unittest.TestCase):
  @classmethod
  def setUpClass(cls):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    cls.Plugin = PentesterApi01Plugin
    cls.endpoints = _endpoints(PentesterApi01Plugin)

  def test_the_surface_is_the_size_we_think_it_is(self):
    # A new endpoint must be added here consciously, not silently.
    self.assertEqual(len(self.endpoints), EXPECTED_ENDPOINTS, sorted(self.endpoints))

  def test_exact_inventory_and_original_first_arguments_are_preserved(self):
    actual = {}
    for name, fn in self.endpoints.items():
      parameters = list(inspect.signature(fn).parameters)[1:]
      actual[name] = parameters[0] if parameters else None
    self.assertEqual(actual, ENDPOINT_FIRST_ARGS)

  def test_only_the_original_model_endpoints_require_the_bearer(self):
    protected = {n for n, fn in self.endpoints.items() if getattr(fn, "__require_token__", False)}
    self.assertEqual(protected, TOKEN_ENDPOINTS | EMITTER_ENDPOINTS | DEMO_AUDIT_ENDPOINTS)

  def test_model_endpoints_have_token_first_and_ordinary_endpoints_have_no_token(self):
    # Mirrors fast_api_web_app.py registration: all_params[0] must be 'token' under require_token.
    bad = []
    for name, fn in self.endpoints.items():
      params = [p.name for p in inspect.signature(fn).parameters.values()
                if p.kind is not inspect.Parameter.VAR_KEYWORD]
      bearer = name in TOKEN_ENDPOINTS | EMITTER_ENDPOINTS | DEMO_AUDIT_ENDPOINTS
      if (bearer and params[:2] != ["self", "token"]) or (not bearer and "token" in params):
        bad.append((name, params[:3]))
    self.assertEqual(bad, [])

  def test_wrong_token_is_denied_before_any_body_runs(self):
    for name in TOKEN_ENDPOINTS:
      fn = self.endpoints[name]
      with self.subTest(endpoint=name):
        plugin = MagicMock()
        with patch.dict("os.environ", {"REDMESH_BACKEND_TOKEN": TEST_CHANNEL_TOKEN}):
          result = fn(plugin, "not-the-channel-token")
        self.assertEqual(result["status_code"], 403, name)
        self.assertEqual(result["error_class"], "backend_auth_invalid", name)
        # The body of every endpoint starts by touching the plugin (self.*); a denial must not.
        self.assertEqual(plugin.method_calls, [], name)
        self.assertNotIn(TEST_CHANNEL_TOKEN, str(result), name)

  def test_missing_token_is_401_and_unconfigured_deployment_fails_closed(self):
    for name in TOKEN_ENDPOINTS:
      fn = self.endpoints[name]
      with self.subTest(endpoint=name):
        plugin = MagicMock()
        with patch.dict("os.environ", {"REDMESH_BACKEND_TOKEN": TEST_CHANNEL_TOKEN}):
          self.assertEqual(fn(plugin, "")["status_code"], 401)
        with patch.dict("os.environ", {}, clear=True):
          self.assertEqual(fn(plugin, TEST_CHANNEL_TOKEN)["error_class"], "backend_auth_unavailable")
        self.assertEqual(plugin.method_calls, [])

  def test_ordinary_calls_work_without_any_token_configuration(self):
    from .read_endpoint_fixtures import read_endpoint_fixture
    with patch.dict("os.environ", {}, clear=True), \
         patch("extensions.business.cybersec.red_mesh.pentester_api_01.get_capability_status", return_value={"ok": True}), \
         read_endpoint_fixture() as fixture:
      self.assertEqual(self.Plugin.get_capability_status(fixture.owner), {"ok": True})
      result = self.Plugin.get_job_status(fixture.owner, "job-1", request_actor=fixture.actor,
                                          tenant_id=fixture.tenant_id)
      self.assertEqual(result["job_id"], "job-1")
      self.assertEqual(result["job"]["job_status"], "FINALIZED")

  def test_protected_operations_deny_before_the_real_account_store_or_downstream_call(self):
    for name in TOKEN_ENDPOINTS:
      for token, configured, expected_status in (("", TEST_CHANNEL_TOKEN, 401),
                                               ("wrong-token", TEST_CHANNEL_TOKEN, 403),
                                               (TEST_CHANNEL_TOKEN, "", 401)):
        with self.subTest(endpoint=name, status=expected_status, configured=bool(configured)):
          plugin = object.__new__(self.Plugin)
          plugin._stream_id = "app"
          plugin.chainstore_hget = MagicMock(side_effect=AssertionError("must not read the store"))
          with patch.dict("os.environ", {"REDMESH_BACKEND_TOKEN": configured}, clear=True), \
               patch(f"extensions.business.cybersec.red_mesh.pentester_api_01.{name}") as downstream:
            kwargs = {"actor": {"account_id": "ops.user"}} if name == "launch_model_test" else {}
            result = self.endpoints[name](plugin, token, **kwargs)
          self.assertEqual(result["status_code"], expected_status)
          plugin.chainstore_hget.assert_not_called()
          downstream.assert_not_called()

  def test_launch_endpoints_deny_a_missing_or_unknown_actor_before_launching(self):
    from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView, TenantMembership

    for name in ("launch_network_scan", "launch_webapp_scan", "launch_test", "launch_model_test"):
      with self.subTest(endpoint=name):
        plugin = MagicMock()
        plugin._resolve_launch_actor = lambda actor=None: (None, {"status_code": 404, "error_class": "actor_not_found"})
        with patch.dict("os.environ", {"REDMESH_BACKEND_TOKEN": TEST_CHANNEL_TOKEN}):
          result = _call_launch(self.endpoints[name], plugin)
        self.assertEqual(result["status_code"], 404, name)

        # And a resolved actor overrides whatever created_by_* the request carried.
        seen = {}
        plugin = MagicMock()
        plugin._resolve_launch_actor = lambda actor=None: (
          AccountView("ops.user", True, tenant_memberships=(TenantMembership("super_tenant_admin", None),)), None)
        target = {
          "launch_network_scan": "extensions.business.cybersec.red_mesh.pentester_api_01.launch_network_scan",
          "launch_webapp_scan": "extensions.business.cybersec.red_mesh.pentester_api_01.launch_webapp_scan",
          "launch_test": "extensions.business.cybersec.red_mesh.pentester_api_01.launch_test",
          "launch_model_test": "extensions.business.cybersec.red_mesh.pentester_api_01.launch_model_test",
        }[name]
        with patch(target, side_effect=lambda self_, **kw: seen.update(kw) or {"ok": True}), \
             patch.dict("os.environ", {"REDMESH_BACKEND_TOKEN": TEST_CHANNEL_TOKEN}):
          _call_launch(self.endpoints[name], plugin, created_by_name="spoofed", created_by_id="spoofed")
        self.assertEqual((seen.get("created_by_name"), seen.get("created_by_id")), ("ops.user", "ops.user"), name)

  def test_the_production_actor_seam_reads_the_account_store(self):
    # The seam resolves through cstore-auth; a MagicMock store yields "not found", never "allowed".
    plugin = MagicMock()
    plugin._stream_id = "app"
    view, err = self.Plugin._resolve_launch_actor(plugin, {"account_id": "someone"})
    self.assertIsNone(view)
    self.assertEqual(err["status_code"], 404)

  def test_launch_endpoints_reject_explicitly_non_active_stored_accounts(self):
    # The two real non-active states, and values no writer produces (which make the record malformed).
    at = {"stateChangedAt": "2026-01-02T00:00:00.000Z", "stateChangedBy": "admin.user"}
    for name in ("launch_network_scan", "launch_webapp_scan", "launch_test", "launch_model_test"):
      for state in ("deactivated", "deleting", None, "", False, 0, [], {}):
        with self.subTest(endpoint=name, state=state):
          plugin = object.__new__(self.Plugin)
          plugin._stream_id = "app"
          plugin.chainstore_hget = MagicMock(return_value=_account_record(state=state, **at))
          target = f"extensions.business.cybersec.red_mesh.pentester_api_01.{name}"
          with patch(target, return_value={"unexpected_launch": True}) as launch, \
               patch.dict("os.environ", {"REDMESH_BACKEND_TOKEN": TEST_CHANNEL_TOKEN}):
            result = _call_launch(self.endpoints[name], plugin, actor={"account_id": "ops.user"})
          self.assertEqual(result.get("status_code"), 404)
          self.assertEqual(result.get("error_class"), "actor_not_found")
          launch.assert_not_called()

  def test_real_reader_denials_stop_all_four_launchers(self):
    cases = (
      ("missing actor", None, None, None, "app", 404),
      ("unknown actor", {"account_id": "ops.user"}, None, None, "app", 404),
      ("tombstoned actor", {"account_id": "ops.user"}, "null", None, "app", 404),
      ("missing stream id", {"account_id": "ops.user"}, {}, None, "", 503),
      ("store failure", {"account_id": "ops.user"}, None, ConnectionError("private store detail"), "app", 503),
    )
    for name in LAUNCH_ENDPOINTS:
      for label, actor, record, failure, stream, status in cases:
        with self.subTest(endpoint=name, case=label):
          plugin = object.__new__(self.Plugin)
          plugin._stream_id = stream
          plugin.chainstore_hget = MagicMock(return_value=record, side_effect=failure)
          env = {}
          if name == "launch_model_test":
            env["REDMESH_BACKEND_TOKEN"] = TEST_CHANNEL_TOKEN
          with patch.dict("os.environ", env, clear=True), \
               patch(f"extensions.business.cybersec.red_mesh.pentester_api_01.{name}") as launch:
            result = _call_launch(self.endpoints[name], plugin, actor=actor)
          self.assertEqual(result["status_code"], status)
          self.assertEqual(result["error_class"], "actor_not_found" if status == 404 else "identity_store_unavailable")
          self.assertNotIn("private store detail", str(result))
          launch.assert_not_called()
          if actor is None or not stream:
            plugin.chainstore_hget.assert_not_called()
          else:
            plugin.chainstore_hget.assert_called_once_with(hkey=f"{stream}:auth", key="ops.user")

  def test_real_active_account_overrides_request_attribution_without_new_token(self):
    for name in LAUNCH_ENDPOINTS:
      for memberships in ([{"role": "super_tenant_admin", "tenant_id": None}],
                          [{"role": "tenant_pentester", "tenant_id": "tn_00000000-0000-4000-8000-000000000001"}]):
        with self.subTest(endpoint=name, memberships=memberships):
          plugin = object.__new__(self.Plugin)
          plugin._stream_id = "app"
          plugin.chainstore_hget = MagicMock(return_value=_account_record(memberships=memberships))
          env = {}
          if name == "launch_model_test":
            env["REDMESH_BACKEND_TOKEN"] = TEST_CHANNEL_TOKEN + "\n"
          with patch.dict("os.environ", env, clear=True), \
               patch(f"extensions.business.cybersec.red_mesh.pentester_api_01.{name}", return_value={"ok": True}) as launch:
            result = _call_launch(self.endpoints[name], plugin, actor={"account_id": " Ops.User ", "role": "admin"},
                                  created_by_name="spoofed", created_by_id="spoofed")
          self.assertEqual(result, {"ok": True})
          plugin.chainstore_hget.assert_called_once_with(hkey="app:auth", key="ops.user")
          self.assertEqual(launch.call_args.kwargs["created_by_name"], "ops.user")
          self.assertEqual(launch.call_args.kwargs["created_by_id"], "ops.user")

  def test_real_reader_rejects_malformed_schema_versions_before_launch(self):
    for name in LAUNCH_ENDPOINTS:
      for version in ([], {}, True, False, 1.0, 0.0, "1", None):
        with self.subTest(endpoint=name, version=version):
          plugin = object.__new__(self.Plugin)
          plugin._stream_id = "app"
          plugin.chainstore_hget = MagicMock(return_value=_account_record(schemaVersion=version))
          env = {}
          if name == "launch_model_test":
            env["REDMESH_BACKEND_TOKEN"] = TEST_CHANNEL_TOKEN
          with patch.dict("os.environ", env, clear=True), \
               patch(f"extensions.business.cybersec.red_mesh.pentester_api_01.{name}") as launch:
            result = _call_launch(self.endpoints[name], plugin, actor={"account_id": "ops.user"})
          self.assertEqual(result["status_code"], 404)
          self.assertEqual(result["error_class"], "actor_not_found")
          launch.assert_not_called()

  def test_preflight_accepts_trimmed_configured_token(self):
    from .test_api import _engagement, _stub_launch_actor
    plugin = _stub_launch_actor(MagicMock())
    with patch.dict("os.environ", {"REDMESH_BACKEND_TOKEN": TEST_CHANNEL_TOKEN + "\n"}, clear=True), \
         patch("extensions.business.cybersec.red_mesh.pentester_api_01.preflight_model_test_provider", return_value={"ok": True}) as preflight:
      self.assertEqual(self.Plugin.preflight_model_test_provider(
        plugin, TEST_CHANNEL_TOKEN, actor={"account_id": "tester"},
        engagement_id=_engagement()["engagement_id"], engagement_asset_id="ea_1"), {"ok": True})
    preflight.assert_called_once()



class TestInternalCallersDoNotReenterEndpoints(unittest.TestCase):
  """Internal calls use module implementations after the public entrypoint checks. Review found
  three such re-entries that
  the surface test above cannot see (it enumerates decorators, not callers)."""

  ENDPOINT_HOSTS = ("pentester_api_01.py", "services", "mixins", "api_mixins", "worker")

  def test_no_plugin_code_calls_an_endpoint_method(self):
    import pathlib
    import re

    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    names = "|".join(sorted(_endpoints(PentesterApi01Plugin)))
    pattern = re.compile(r"\b(owner|self|plugin)\.(%s)\s*\(" % names)
    root = pathlib.Path(__file__).resolve().parents[1]
    offenders = []
    for path in root.rglob("*.py"):
      rel = path.relative_to(root)
      if rel.parts[0] == "tests" or not (rel.parts[0] in self.ENDPOINT_HOSTS or str(rel) in self.ENDPOINT_HOSTS):
        continue
      for lineno, line in enumerate(path.read_text().splitlines(), 1):
        if pattern.search(line) and not line.lstrip().startswith(("def ", "#")):
          offenders.append(f"{rel}:{lineno}: {line.strip()}")
    self.assertEqual(offenders, [])

  def test_launch_test_compat_shim_reaches_the_module_launcher_with_attribution(self):
    from extensions.business.cybersec.red_mesh.services import launch_api
    from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView, TenantMembership

    plugin = MagicMock()
    _known_rollout(plugin)
    plugin._resolve_launch_actor = lambda actor=None: (
      AccountView("ops.user", True, tenant_memberships=(TenantMembership("super_tenant_admin", None),)), None)
    seen = {}
    with patch.object(launch_api, "launch_network_scan", side_effect=lambda owner, **kw: seen.update(kw) or {"ok": True}):
      result = self.Plugin.launch_test(
        plugin, target="example.com", scan_type="network", authorized=True,
        actor={"account_id": "ops.user"},
      )
    self.assertEqual(result, {"ok": True})
    self.assertEqual((seen.get("created_by_name"), seen.get("created_by_id")), ("ops.user", "ops.user"))

  @classmethod
  def setUpClass(cls):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    cls.Plugin = PentesterApi01Plugin


if __name__ == "__main__":
  unittest.main()
