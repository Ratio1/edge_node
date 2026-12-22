"""Resolve the Hugging Face credential at its download boundary."""


def resolve_hf_token(configured, lookup, use_edge_token=True):
  """Preserve configured and implicit Hugging Face token precedence.

  Accept only the two Hugging Face names when deferred configuration points
  into the node's private startup store.

  Parameters
  ----------
  configured : str, bool or None
    Token, deferred reference or Hugging Face client token option.
  lookup : callable
    Scoped credential reader that returns None for absent names.
  use_edge_token : bool, optional
    Also read the Edge-specific token as a default for existing consumers.

  Returns
  -------
  str, bool or None
    Option to pass directly to the Hugging Face client.

  Examples
  --------
  >>> resolve_hf_token('configured', {}.get)
  'configured'
  """
  if configured in ('$EE_HF_TOKEN', '$HF_TOKEN'):
    configured = lookup(configured[1:])  # Deferred lookup can only select a Hugging Face credential.
  if configured is not None and configured is not True:
    return configured  # Preserve explicit values and the client's explicit no-auth flag.
  if use_edge_token and configured is None:
    edge_token = lookup('EE_HF_TOKEN')  # The existing Edge-specific fallback precedes implicit HF auth.
    if edge_token is not None:
      return edge_token
  hf_token = lookup('HF_TOKEN')  # Reproduce Hugging Face's implicit environment token reader.
  if hf_token:
    from huggingface_hub.constants import HF_HUB_DISABLE_IMPLICIT_TOKEN

    if configured is True or not HF_HUB_DISABLE_IMPLICIT_TOKEN:
      hf_token = hf_token.replace('\r', '').replace('\n', '').strip()  # Match the HF client's normal cleanup.
      if hf_token:
        return hf_token
  return configured  # Keep the client's other implicit sources and token-required behavior.
