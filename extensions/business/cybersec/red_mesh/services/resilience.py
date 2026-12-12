def _safe_log(owner, message: str, color: str = None):
  logger = getattr(owner, "P", None)
  if callable(logger):
    if color is None:
      logger(message)
    else:
      logger(message, color=color)


def _safe_audit(owner, event: str, payload: dict):
  audit = getattr(owner, "_log_audit_event", None)
  if callable(audit):
    audit(event, payload, required=False)  # RM-308: a missed audit entry never aborts a retry


def run_bounded_retry(owner, action: str, attempts: int, operation, is_success=None):
  """Run a side-effecting operation with bounded retries and observable logs."""
  attempts = max(int(attempts or 1), 1)
  last_result = None
  operation_failed = False
  success_check = is_success or (lambda value: bool(value))

  for attempt in range(1, attempts + 1):
    try:
      last_result = operation()
      succeeded = success_check(last_result)
    except Exception:
      operation_failed = True
      last_result = None
      _safe_log(owner, f"[RETRY] {action} attempt {attempt}/{attempts} failed: operation_failed", color='y')
    else:
      if succeeded:
        if attempt > 1:
          _safe_log(owner, f"[RETRY] {action} succeeded on attempt {attempt}/{attempts}")
          _safe_audit(owner, "retry_recovered", {
            "action": action,
            "attempt": attempt,
            "attempts": attempts,
          })
        return last_result
      _safe_log(owner, f"[RETRY] {action} attempt {attempt}/{attempts} did not meet success criteria", color='y')

    if attempt < attempts:
      _safe_audit(owner, "retry_attempt", {
        "action": action,
        "attempt": attempt,
        "attempts": attempts,
      })

  payload = {"action": action, "attempts": attempts}
  if operation_failed:
    payload["error"] = "operation_failed"
  _safe_audit(owner, "retry_exhausted", payload)
  return last_result
