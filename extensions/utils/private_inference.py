"""Shared LLM private inference settings for the API and serving workers."""

PRIVATE_INFERENCE = 'PRIVATE_INFERENCE'


def is_private_inference_input(payload):
  """Recognize the internal marker on a private loopback input.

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
  return payload.get(PRIVATE_INFERENCE) is True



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
