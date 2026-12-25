"""RM-026 I1b B6: admission for analyze_job.

This is the one endpoint with a genuinely measurable TOCTOU window. The work is submitted to an
executor and finalized later on the plugin loop, and `_ManualAnalysisWork` is frozen with no plugin
reference, so the worker cannot revalidate. `_finalize_manual_analysis` is therefore the only place
a completion effect can be re-checked -- which is exactly what the owner's decision requires.

RM-084 P3 removed the unscoped half: the caller names a tenant, the gate is the matrix's own
`analysis:run`, and that operation binds Allow Pentester -- so every case here says which side of
that switch it is on.
"""
import asyncio
import json
import sys
import time
from unittest.mock import Mock, patch

import pytest

from extensions.business.cybersec.red_mesh.llm_input_builder import build_llm_input
from .read_endpoint_fixtures import allow_pentester, as_role, read_endpoint_fixture
from .test_tenant_read_native import (  # noqa: F401  (read_native is a fixture)
  install, read_native, request, scheduler_comms,
)

SECRET = "mock-only-b6-canary"
BODY = {"job_id": "job-1", "analysis_type": "summary"}
OTHER_TENANT = "tn_2f4b7c1e-9a35-4d02-8f61-7c3b5d9e1a4f"


@pytest.mark.parametrize("fault,status", (
  ("actor", 404), ("deleted", 404), ("inactive", 404), ("none_scope", 404),
  ("tenant_user", 403), ("pentesting_off", 403), ("missing_tenant", 400),
  ("unknown_tenant", 404), ("identity_store", 503),
))
def test_denials_never_prepare_or_submit_analysis(fault, status):
  with read_endpoint_fixture(bound=True, role="super_tenant_admin") as fixture:
    account = fixture.store.data[("deployment:auth", "reader")]
    actor, tenant_id = fixture.actor, allow_pentester(fixture)
    if fault == "actor": actor = None
    elif fault == "deleted": fixture.store.data.pop(("deployment:auth", "reader"))
    elif fault == "inactive": fixture.store.account("reader", active=False)
    elif fault == "none_scope": account["memberships"] = []
    elif fault == "tenant_user": as_role(fixture, "tenant_user")
    # analysis:run binds Allow Pentester for the Tenant Pentester; the platform roles are exempt,
    # as they are for launch (RM-078, owner 2026-09-30).
    elif fault == "pentesting_off":
      as_role(fixture, "tenant_pentester")
      allow_pentester(fixture, False)
    elif fault == "missing_tenant": tenant_id = None
    elif fault == "unknown_tenant": tenant_id = OTHER_TENANT
    elif fault == "identity_store": fixture.store.fail_hkey = "deployment:auth"

    result = fixture.Plugin.analyze_job(fixture.owner, **BODY, request_actor=actor,
                                        tenant_id=tenant_id)
    assert result.get("status_code") == status
    assert result.get("success") is False
    # Admission ran before any preparation: no analysis slot was claimed.
    assert fixture.owner.__dict__.get("_manual_analysis_state") is None


def test_a_denied_caller_cannot_observe_or_disturb_the_busy_state():
  """The manual-analysis slot is global. A denial must not read or clear it, or an unadmitted
  caller could probe whether an analysis is running and interfere with the drain."""
  with read_endpoint_fixture(bound=True) as fixture:
    tenant_id = allow_pentester(fixture)
    as_role(fixture, "tenant_user")
    fixture.owner._manual_analysis_state = {"pending_id": "existing", "job_id": "other"}
    result = fixture.Plugin.analyze_job(fixture.owner, **BODY, request_actor=fixture.actor,
                                        tenant_id=tenant_id)
    assert result.get("status_code") == 403
    assert result.get("error") != "analysis_busy", (
      "a denied caller learned the analysis slot was occupied")
    assert fixture.owner._manual_analysis_state == {"pending_id": "existing", "job_id": "other"}


def test_completion_revalidates_the_requester_before_any_completion_effect():
  """The worker is frozen and plugin-less, so the requester travels on the state and
  _finalize_manual_analysis is the only seam that can re-check it. A requester revoked while the
  analysis ran must not have its result persisted."""
  for revoke, expect_denial in ((True, True), (False, False)):
    with read_endpoint_fixture(bound=True, role="tenant_pentester") as fixture:
      tenant_id = allow_pentester(fixture)
      outcome = sys.modules[fixture.Plugin.__module__]._ManualAnalysisOutcome(
        sections={"executive_headline": "done"}, failed=False)
      state = {"job_id": "job-1", "pass_nr": 1, "job_revision": 1, "report_cid": "pass",
               "request_actor": fixture.actor, "tenant_id": tenant_id}
      if revoke:
        as_role(fixture, "tenant_user")
      reached = Mock(side_effect=RuntimeError(SECRET))
      # Bound on the instance, not the class, where the plugin reads it through `self`; a class
      # patch would bind nothing there and the canary would be vacuous.
      fixture.owner._get_job_from_cstore = Mock(side_effect=RuntimeError("unscoped read"))
      with patch.object(fixture.Plugin, "_manual_analysis_state_matches", reached):
        if expect_denial:
          result = fixture.Plugin._finalize_manual_analysis(fixture.owner, state, outcome)
          assert result == {"success": False, "error": "forbidden", "status_code": 403}
          reached.assert_not_called()
        else:
          # Control: without the revocation the same call runs on past revalidation, so the denial
          # above came from the actor and not from an unconditional early return.
          with pytest.raises(RuntimeError, match=SECRET):
            fixture.Plugin._finalize_manual_analysis(fixture.owner, state, outcome)
      # Either way the completion step works from the revalidated snapshot, never a fresh
      # unscoped read of the same record.
      fixture.owner._get_job_from_cstore.assert_not_called()


def test_the_checked_snapshot_reaches_the_preparation_step():
  """Admission reads the job once under the reader's authority. The preparation step must consume
  that snapshot; a signature check cannot see the call site, so capture the real object and refuse
  any second unscoped read of the same record."""
  with read_endpoint_fixture(bound=True, role="tenant_pentester") as fixture:
    tenant_id = allow_pentester(fixture)
    admitted = []
    real_snapshot = fixture.Plugin._admitted_snapshot

    def _record(instance, *args, **kwargs):
      snapshot, mode = real_snapshot(instance, *args, **kwargs)
      admitted.append(snapshot)
      return snapshot, mode

    received = []
    fixture.owner._get_job_from_cstore = Mock(side_effect=RuntimeError(SECRET))
    with patch.object(fixture.Plugin, "_admitted_snapshot", _record), \
         patch.object(fixture.Plugin, "_prepare_manual_analysis",
                      side_effect=lambda _p, _job_id, *, checked_job: (
                        received.append(checked_job) or (None, {"error": "stop"}))):
      fixture.Plugin.analyze_job(fixture.owner, **BODY, request_actor=fixture.actor,
                                 tenant_id=tenant_id)
    assert len(admitted) == 1 and admitted[0] is not None
    assert received == [admitted[0]], (
      "the preparation step did not receive the admitted snapshot: %r" % (received,))
    fixture.owner._get_job_from_cstore.assert_not_called()


@pytest.mark.parametrize("conclusion,kept,validation", (
  ("Act now.", "Act now.", None),
  ("Act now.\n\nLogin works with admin:admin; the host is compromised.", "Act now.",
   {"ok": True, "errors": [], "warnings": [
     {"code": "unsupported_claim_removed", "field": "conclusion",
      "message": "Not quoted: the sentence may hold a credential."}]}),
  ("Act now. The password is Velvet99x.", "Act now. The password is ***.", None),
))
def test_the_worker_stores_removed_claims_and_nothing_for_a_clean_report(conclusion, kept, validation):
  reply = {
    "executive_headline": "Exposure needs attention.", "background_draft": "External assessment.",
    "overall_posture": "Risk is high.", "recommendation_summary": ["Restrict access."],
    "strategic_roadmap": {"near_term": [], "mid_term": [], "long_term": []},
    "attack_chain_narratives": [], "coverage_gaps": [], "conclusion": conclusion,
  }
  with read_endpoint_fixture(bound=True) as fixture:
    module = sys.modules[fixture.Plugin.__module__]
    work = module._ManualAnalysisWork(
      llm_input=build_llm_input(findings=[], aggregated_report={}, engagement=None),
      llm_config={"MODEL": "CyberSecQwen-4B.Q4_K_M.gguf", "PROVIDER": "local"},
      api_host="127.0.0.1", api_port=8080, deadline_monotonic=time.monotonic() + 60)
    with patch.object(module, "_bounded_provider_post", return_value=json.dumps(
        {"choices": [{"message": {"content": json.dumps(reply)}}]}).encode()):
      outcome = module._run_manual_analysis_worker(work)
  assert outcome.failed is False
  assert outcome.sections["conclusion"] == kept
  assert outcome.sections.get("validation") == validation


@pytest.mark.parametrize("response_format", ("RAW", "WRAPPED"))
@pytest.mark.parametrize("fault,status", (("tenant_user", 403), ("actor", 404)))
def test_the_denial_keeps_its_status_over_the_wire(read_native, response_format, fault, status):
  """Five earlier controls in this series were live in the plugin and inert over HTTP, so the
  admission decision is asserted at the boundary, in both response formats, not from a direct
  plugin call. The generated server honours the plugin's own `status_code` (basic_server.j2), which
  is what carries 403/404 here -- `analyze_job` is deliberately not on the strict read transport."""
  module, _ = read_native
  install(module)
  with read_endpoint_fixture(bound=True, role="tenant_pentester") as fixture:
    module.eng = scheduler_comms(fixture, response_format)
    payload = {**BODY, "request_actor": fixture.actor, "tenant_id": allow_pentester(fixture)}
    if fault == "tenant_user":
      as_role(fixture, "tenant_user")
    else:
      payload.pop("request_actor")
    actual, _headers, body, calls = asyncio.run(request(module, "analyze_job", payload))
    assert actual == status, body
    assert calls == 1
    assert fixture.owner.__dict__.get("_manual_analysis_state") is None
    assert "mock-only" not in body.decode()


@pytest.mark.parametrize("response_format", ("RAW", "WRAPPED"))
def test_the_typed_operational_codes_still_reach_the_wire(read_native, response_format):
  """Admission must not cost `analyze_job` its own typed codes. Putting it on the strict read
  transport did exactly that: `_read_error_response` allowlists only {400,401,403,404,405,503}, so
  analysis_busy 409 -- and analysis_state_changed, analysis_request_unavailable,
  analysis_input_too_large, analysis_input_invalid, analysis_timeout with it -- arrived as a generic
  `unavailable`, losing the `retryable` flag a client needs. The suite that asserts 409 over HTTP
  renders the server without the guard, so only a guarded fixture like this one can see it."""
  module, _ = read_native
  install(module)
  with read_endpoint_fixture(bound=True, role="tenant_pentester") as fixture:
    module.eng = scheduler_comms(fixture, response_format)
    tenant_id = allow_pentester(fixture)
    occupied = {"pending_id": "existing", "job_id": "other"}
    fixture.owner._manual_analysis_state = occupied
    status, _headers, body, calls = asyncio.run(request(module, "analyze_job",
      {**BODY, "request_actor": fixture.actor, "tenant_id": tenant_id}))
    assert calls == 1
    assert status == 409, body
    detail = json.loads(body)["detail"]
    if response_format == "RAW":
      # RAW unwraps the typed dict to its bare error string, so the code survives and the
      # `retryable` flag does not. Pre-existing divergence, asserted rather than assumed.
      assert detail == {"detail": "analysis_busy"}
    else:
      assert detail["error"] == "analysis_busy"
      assert detail["retryable"] is True
    assert fixture.owner._manual_analysis_state == occupied
