"""Load node-private dAuth support when the installed Core provides it."""

try:
  import naeural_core.config.runtime_dauth_credentials as runtime_dauth_credentials
except ModuleNotFoundError as error:
  # Older Core uses its existing environment-backed paths. A broken new module must fail visibly.
  if error.name not in {"naeural_core.config", "naeural_core.config.runtime_dauth_credentials"}:
    raise
  runtime_dauth_credentials = None


def dauth_redaction_values(shmem):
  """Return literals for filtering a connector's command and inherited environment.

  Include the node's private dAuth credentials when the installed Core holds them.

  Parameters
  ----------
  shmem : dict or None
    Process-local shared state of the node, if available.

  Returns
  -------
  tuple of str
    Additional credential literals to filter.

  Examples
  --------
  >>> dauth_redaction_values(None)
  ()
  """
  if runtime_dauth_credentials is None:
    return ()  # Released Core already filters values held in the environment.
  return tuple(runtime_dauth_credentials.dauth_redaction_values(shmem))  # Keep private values out of the child.
