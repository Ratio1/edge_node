"""Engagements without a signed pack, as the one-step creation left them (RM-361): they keep working.

The rows are built by today's record code, so a change of the row shape changes them too.

For a test that needs an engagement to exist. Where the creation is the subject, activate a draft.
"""
from datetime import datetime, timezone


def legacy_engagement(service, actor, tenant_id, request_id, display_name, valid_from, valid_until, context, assets,
                      documents=None, contract_id=None, created_at=None, **roe):
  """Store the row the one-step creation wrote and answer its view; `documents` are verified references."""
  documents = documents or []
  tenant, account = service._authorized_tenant(actor, tenant_id, "engagements:create")
  request = service._engagement_request(display_name, valid_from, valid_until, context, assets, documents, None, roe=roe)
  record = service._engagement_record(
    account, tenant_id, request_id, request, service._tenant_contract_sha256(tenant, contract_id), documents, None,
    created_at or datetime.now(timezone.utc).isoformat())
  del record["committed_at"]  # only an activation writes it
  record = service._with_assets(record, service._engagement_assets(request["assets"], {"tenant_id": tenant_id}))
  engagement_id = record["engagement_id"]
  service.store.put("engagement", tenant_id, engagement_id, record=record)
  return {"success": True, "status_code": 200,
          "data": service._engagement_row(service.store.get("engagement", tenant_id, engagement_id), tenant)}


def legacy_document(plugin, actor, tenant_id, filename, content_b64, kind, title, comment=""):
  """The reference of a file stored by the engagement upload, which is refused since only a draft makes an engagement."""
  from extensions.business.cybersec.red_mesh.services.engagement_documents import store_engagement_document
  return store_engagement_document(plugin._document_store(), filename=filename, content_b64=content_b64, kind=kind,
                                   title=title, comment=comment, tenant_id=tenant_id, uploaded_by=actor["account_id"])["ref"]


def legacy_plugin_engagement(plugin, actor, tenant_id, request_id, display_name, valid_from, valid_until, context,
                             assets, document_refs=None, **fields):
  """`legacy_engagement` with its uploaded files bound and its anchors written, as it stands on a live deployment."""
  from extensions.business.cybersec.red_mesh.services.engagement_documents import resolve_engagement_document
  documents = [resolve_engagement_document(plugin._document_store(), ref, tenant_id=tenant_id,
                                           uploaded_by=actor["account_id"]) for ref in document_refs or []]
  result = legacy_engagement(plugin._execution_service(), actor, tenant_id, request_id, display_name, valid_from,
                             valid_until, context, assets, documents=documents, **fields)
  return plugin._anchored(result, tenant_id, result["data"]["engagementId"])
