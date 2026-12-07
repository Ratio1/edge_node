"""Validation of Navigator-originated audit events (`record_audit_event`, RM-115 phase 3).

Pure checks, no store access. The field names and types are `http_runtime._EFFECT_FIELDS
["record_audit_event"]` (the HTTP guard refuses any other top-level field); RM-292 phase 4 adds
`actor_signature` and `wallet_signed` there and in `validate_emitted`. The chain fields (`seq`, hashes, `node`, `chain_id`), `source` and
`occurred_at` are never accepted: the edge sets them.
"""
import json
import re

from .audit import new_body, request_id as checked_request_id
from .engagement_drafts import valid_tenant_id
from .ports import AuditStoreError

# Action names the Navigator may emit (contract §Audit; Navigator `logAuthEvent` mapping in the
# phase-3 report). Anything else is refused: the edge writes the other actions itself.
# Refused class (contract §Failure rule): the Navigator appends a decision entry first and applies the
# change after; a change that then fails appends `<event>_failed` with `ref_seq` = the decision's `seq`.
REFUSED_ACTIONS = frozenset({
  "account_created", "account_state_changed", "account_removed", "membership_changed",
  "account_wallet_changed",  # wallet set, confirm and remove (payload `{action}`)
})
FAILURE_ACTIONS = frozenset(action + "_failed" for action in REFUSED_ACTIONS)
EMITTED_ACTIONS = REFUSED_ACTIONS | FAILURE_ACTIONS | frozenset({
  "login_succeeded", "login_failed", "password_changed", "password_reset",
  "report_exported", "evidence_exported",
  # Best effort: a refused wallet change, a wallet write that could not be confirmed, and the
  # own-password mark failure (`account.own_password_mark_failed`, lib/auth/store/accounts.ts).
  "wallet_refused", "wallet_write_unconfirmed", "account_own_password_mark_failed",
})
MAX_PAYLOAD_BYTES = 4096
_REASON = re.compile(r"[a-z0-9_]{1,128}\Z")


class EmitterInvalid(ValueError):
  """The call is malformed; nothing is recorded. Carries no input."""


def validate_emitted(*, event, request_id, tenant_id, actor, object_ref, outcome, reason, payload,
                     ref_seq=0, decision=False):
  """Return the `_log_audit_event` details for a valid call; raise `EmitterInvalid` otherwise."""
  if not isinstance(event, str) or event not in EMITTED_ACTIONS:
    raise EmitterInvalid("event")
  if not isinstance(request_id, str) or not request_id:  # the server never generates one here
    raise EmitterInvalid("request_id")
  if tenant_id is not None and not valid_tenant_id(tenant_id):
    raise EmitterInvalid("tenant_id")
  if not isinstance(actor, dict) or actor.keys() != {"account_id", "role"}:
    raise EmitterInvalid("actor")
  if not isinstance(object_ref, dict) or object_ref.keys() != {"kind", "id"}:
    raise EmitterInvalid("object")
  # `ref_seq` (0 = absent) belongs to a failure entry and only there; `decision` marks a write-ahead
  # entry, which is an allowed entry of a refused-class action. Whether the `seq` exists is the store's check.
  if (event in FAILURE_ACTIONS) != (ref_seq != 0) or type(ref_seq) is not int or ref_seq < 0:
    raise EmitterInvalid("ref_seq")
  if event in FAILURE_ACTIONS and outcome != "failed":
    raise EmitterInvalid("outcome")
  if decision is not False and (decision is not True or event not in REFUSED_ACTIONS or outcome != "allowed"):
    raise EmitterInvalid("decision")
  if reason is not None and (not isinstance(reason, str) or not _REASON.fullmatch(reason)
                             or outcome == "allowed"):  # the writer drops a reason on an allowed entry
    raise EmitterInvalid("reason")
  if payload is not None:
    try:
      if not isinstance(payload, dict) or len(json.dumps(payload, ensure_ascii=False).encode("utf-8")) > MAX_PAYLOAD_BYTES:  # raw keys and values, before redaction
        raise EmitterInvalid("payload")
    except (TypeError, ValueError, RecursionError):  # ValueError includes UnicodeEncodeError (a surrogate)
      raise EmitterInvalid("payload") from None
  try:  # the chain's own validator is the one schema: ids, outcome, UUIDv4, payload value types
    checked_request_id(request_id)
    new_body(tenant_id=tenant_id, actor={**actor, "source": "console"}, action=event,
             object_kind=object_ref["kind"], object_id=object_ref["id"], outcome=outcome, reason=reason,
             requested_id=request_id, payload=payload)
  except (AuditStoreError, UnicodeError, RecursionError):  # unpaired surrogate, too-deep payload
    raise EmitterInvalid("fields") from None
  return {"tenant_id": tenant_id, "actor": actor["account_id"], "actor_role": actor["role"],
          "source": "console", "object_kind": object_ref["kind"], "object_id": object_ref["id"],
          "outcome": outcome, "reason": reason, "audit_request_id": request_id,
          "change_payload": {} if payload is None else payload,
          **({"ref_seq": ref_seq} if ref_seq else {}), **({"decision": True} if decision else {})}
