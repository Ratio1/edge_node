"""RM-337: attestation v2 anchor body, outbox and sink. Feature code calls `anchor_event` only."""
from .outbox import (account_erased, anchor_event, attestation_secret, count_recent, drain, erase_person, list_anchors,
                     mark_account_erased, read_body)
from ..repositories.cstore import AttestationStoreError

__all__ = ["AttestationStoreError", "account_erased", "mark_account_erased", "anchor_event", "attestation_secret", "drain",
           "count_recent", "erase_person", "list_anchors", "read_body"]
