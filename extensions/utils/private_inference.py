"""Shared LLM private inference settings and transition compatibility."""

PRIVATE_INFERENCE = 'PRIVATE_INFERENCE'
_LEGACY_INSTANCE_ID = 'phishops-email-drafts'


def is_legacy_private_instance(instance_id):
  """Recognize the instance served by the legacy private profile adapter.

  Parameters
  ----------
  instance_id : str or None
    Configured instance identifier or the identifier on an existing queue entry.

  Returns
  -------
  bool
    Whether to apply the legacy profile contract.

  Examples
  --------
  >>> is_legacy_private_instance('new-instance')
  False
  """
  return instance_id == _LEGACY_INSTANCE_ID


def is_private_inference_input(payload):
  """Recognize a private loopback input and entries queued by legacy Edge.

  Parameters
  ----------
  payload : dict
    Structured loopback payload from the inference plugin.

  Returns
  -------
  bool
    Whether to carry private handling into the worker and its output.

  Examples
  --------
  >>> is_private_inference_input({'PRIVATE_INFERENCE': True})
  True
  """
  return payload.get(PRIVATE_INFERENCE) is True or is_legacy_private_instance(payload.get('INSTANCE_ID'))


def private_health_key(instance_id):
  """Choose the private readiness field expected by the instance's client.

  Parameters
  ----------
  instance_id : str
    Configured instance identifier.

  Returns
  -------
  str
    Field name for the numeric profile readiness marker.

  Examples
  --------
  >>> private_health_key('new-instance')
  'private_inference_profile'
  """
  if is_legacy_private_instance(instance_id):
    return 'phishops_private_draft_profile'
  return 'private_inference_profile'


def private_exception_redaction_supported(plugin):
  """Check the code-owned Core capability for the selected private profile.

  Parameters
  ----------
  plugin : object
    Inference API instance inheriting Core's FastAPI implementation.

  Returns
  -------
  bool
    Whether Core supports redaction for this instance's profile.

  Examples
  --------
  >>> private_exception_redaction_supported(object())
  False
  """
  if getattr(plugin, 'PRIVATE_INFERENCE_REDACTED_EXCEPTIONS', False) is True:
    return True
  # Older Core redacts exception diagnostics for this exact legacy ID only.
  return (getattr(plugin, 'PHISHOPS_REDACTED_EXCEPTIONS', False) is True
          and is_legacy_private_instance(plugin.get_instance_id()))


def private_serving_params(ai_engine, startup_params):
  """Find the startup block Core uses for a single supported private engine.

  Parameters
  ----------
  ai_engine : str or list
    Engine selection from the effective instance configuration.
  startup_params : object
    Flat or engine-keyed startup parameters.

  Returns
  -------
  dict or None
    Existing GGUF startup block, or None for incompatible configuration.

  Examples
  --------
  >>> private_serving_params('LLAMA_CPP_GGUF', {'MODEL_INSTANCE_ID': 'private'})
  {'MODEL_INSTANCE_ID': 'private'}
  """
  # Core uses the exact lowercased engine name and requires keyed params for a list.
  engines = ai_engine if isinstance(ai_engine, list) else [ai_engine]
  if len(engines) != 1 or not isinstance(engines[0], str) or engines[0].lower() != 'llama_cpp_gguf':
    return None
  if not isinstance(startup_params, dict):
    return None
  if isinstance(ai_engine, str) and 'llama_cpp_gguf' not in startup_params:
    return startup_params
  block = startup_params.get('llama_cpp_gguf')
  return block if isinstance(block, dict) else None
