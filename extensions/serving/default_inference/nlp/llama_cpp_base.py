"""
TODO: example pipeline with additional explanations
"""
import os

from extensions.serving.base.base_llm_serving import BaseLlmServing as BaseServingProcess
from llama_cpp import Llama, llama_cpp as llama_cpp_lib
from extensions.serving.mixins_llm.llm_utils import LlmCT
from extensions.utils.private_inference import PRIVATE_INFERENCE, is_private_inference_input

__VER__ = "0.1.0"


MODEL_N_CTX_MIN_VALUE = 512
MODEL_N_CTX_DEFAULT_VALUE = 4096
MODEL_N_BATCH_DEFAULT_VALUE = 512


_CONFIG = {
  **BaseServingProcess.CONFIG,

  "DEFAULT_DEVICE"        : "cpu",

  "SKIP_ERRORS"           : True,
  "DETERMINISTIC_MODE": False,  # If True, will use deterministic algorithms in PyTorch

  # Possible values of None, 4, 8, 16, 32
  # where None is the default model config.
  "MODEL_WEIGHTS_SIZE"    : None,

  "MODEL_N_CTX": MODEL_N_CTX_DEFAULT_VALUE,

  "MODEL_NAME": None,
  "MODEL_FILENAME": None,
  "MODEL_REVISION": None,
  "MODEL_PATH": None,

  # Format used to compute the prompt for the model
  "CHAT_FORMAT": None,
  # Variables passed to the model's chat template on every request, e.g.
  # {"enable_thinking": False} for a Qwen3.5 template that opens <think> otherwise.
  "CHAT_TEMPLATE_KWARGS": None,
  # Stop string or list of strings forwarded to every completion.
  "STOP": None,
  # This can cause massive memory overhead.
  # Better used only for strong machines.
  "DRAFT_MODEL": None,
  # None means it will be 0 if no gpu is available and -1 if gpu available
  # TODO: have method for partial moving of the layers depending on the
  #  available VRAM
  "N_GPU_LAYERS": None,
  "N_THREADS": None,

  # Private inference profiles may suppress prompt and completion values from logs.
  # The default preserves existing diagnostics for every current serving profile.
  "REDACT_CONTENT_LOGS": False,

  "VERBOSE_MODEL_LOGS": True,

  # Format used by the model when answering requests
  "DEFAULT_RESPONSE_FORMAT": None,

  'VALIDATION_RULES': {
    **BaseServingProcess.CONFIG['VALIDATION_RULES'],
  },

}


class LlamaCppBaseServingProcess(BaseServingProcess):
  CONFIG = _CONFIG

  def _get_model_path(self):
    model_path = self.cfg_model_path
    if model_path is None:
      return None
    if isinstance(model_path, str):
      model_path = model_path.strip()
      if not model_path:
        return None
    return os.path.abspath(os.path.expanduser(os.fspath(model_path)))

  def _get_model_path_display_name(self, model_path):
    model_name = os.path.basename(model_path.rstrip(os.sep))
    return model_name or "local_gguf_model"

  def _download_hf_model(self, model_id, model_filename, model_revision):
    """Resolve a GGUF artifact through the authenticated Hugging Face client."""
    from huggingface_hub import hf_hub_download

    return hf_hub_download(
      repo_id=model_id,
      filename=model_filename,
      revision=model_revision,
      cache_dir=self.cache_dir,
      token=self.hf_token,
    )

  def _load_tokenizer(self):
    # llama.cpp uses built-in tokenizer
    return

  def get_model_name(self):
    model_path = self._get_model_path()
    if model_path is not None:
      return self._get_model_path_display_name(model_path)
    # endif local model path
    model_id = self.cfg_model_name
    model_filename = self.cfg_model_filename
    if model_id is None or model_filename is None:
      raise ValueError("Either MODEL_PATH or both MODEL_NAME and MODEL_FILENAME must be specified for Llama_cpp models.")
    # endif model id/filename check
    return f"{model_id}/{model_filename}"

  def get_chat_format(self):
    return self.cfg_chat_format

  def get_draft_model(self):
    return self.cfg_draft_model

  def get_n_gpu_layers(self):
    configured_n_gpu_layers = self.cfg_n_gpu_layers
    gpu_info = self.log.gpu_info()
    gpu_available = len(gpu_info) > 0
    gpu_offload_supported = self._llama_supports_gpu_offload()
    # Initially, only CPU is used.
    n_gpu_layers = 0
    if configured_n_gpu_layers is None:
      # AUTO: If gpu is available attempt to move all layers on GPU
      if gpu_available and gpu_offload_supported is False:
        self.P("WARN: GPU detected, but llama-cpp-python was built without GPU offload support. Switching to N_GPU_LAYERS=0.")
      else:
        n_gpu_layers = -1 if gpu_available else 0
    else:
      # CONFIGURED: n_gpu_layers provided => check if valid
      if configured_n_gpu_layers != 0:
        if not gpu_available:
          self.P(f"WARN: N_GPU_LAYERS={configured_n_gpu_layers}, but GPU not available. Switching to N_GPU_LAYERS=0.")
        elif gpu_offload_supported is False:
          self.P(
            f"WARN: N_GPU_LAYERS={configured_n_gpu_layers}, but llama-cpp-python was built without GPU offload support. "
            "Switching to N_GPU_LAYERS=0."
          )
        else:
          n_gpu_layers = configured_n_gpu_layers
      # endif n_gpu_layers provided and not 0
    # endif n_gpu_layers auto
    return n_gpu_layers

  def _llama_supports_gpu_offload(self):
    support_fn = getattr(llama_cpp_lib, 'llama_supports_gpu_offload', None)
    if not callable(support_fn):
      return None
    try:
      return bool(support_fn())
    except Exception as exc:
      self.P(f"WARN: Could not determine llama.cpp GPU offload support: {exc}")
      return None

  def get_default_response_format(self):
    return self.cfg_default_response_format

  def _load_model(self):
    model_path = self._get_model_path()
    configured_model_path = model_path is not None
    model_id = self.cfg_model_name
    model_filename = self.cfg_model_filename
    model_revision = self.cfg_model_revision
    if model_path is not None:
      model_ref = self._get_model_path_display_name(model_path)
      if not os.path.isfile(model_path):
        raise FileNotFoundError(f"Llama_cpp MODEL_PATH does not exist or is not a file: {model_ref}")
      # endif invalid local path
      safe_model_id = model_ref
    else:
      if model_id is None or model_filename is None:
        raise ValueError("Either MODEL_PATH or both MODEL_NAME and MODEL_FILENAME must be specified for Llama_cpp models.")
      # endif model id/filename check
      model_ref = f"{model_id}/{model_filename}"
      safe_model_id = model_id
      model_path = self._download_hf_model(model_id, model_filename, model_revision)
      if not os.path.isfile(model_path):
        raise FileNotFoundError(f"Downloaded Llama_cpp model is unavailable: {model_filename}")
    # endif local path

    n_ctx = self.cfg_model_n_ctx
    if not isinstance(n_ctx, (int, float)):
      n_ctx = MODEL_N_CTX_DEFAULT_VALUE
    # endif not int/float
    n_ctx = max(MODEL_N_CTX_MIN_VALUE, int(n_ctx))

    model_params = {
      'n_ctx': n_ctx,
      'seed': self.cfg_generation_seed,
      'n_batch': MODEL_N_BATCH_DEFAULT_VALUE,
      'chat_format': self.get_chat_format(),
      'draft_model': self.get_draft_model(),
      'n_gpu_layers': self.get_n_gpu_layers(),
      'verbose': self.cfg_verbose_model_logs,
    }
    n_threads = self.cfg_n_threads
    if isinstance(n_threads, (int, float)) and int(n_threads) > 0:
      model_params['n_threads'] = int(n_threads)
    # endif configured thread count

    if configured_model_path:
      self.P(f"Loading Llama_cpp model from local file '{model_ref}' with parameters: {self.json_dumps(model_params, indent=2)}")
    else:
      self.P(f"Loading Llama_cpp model '{model_id}' from file '{model_filename}' with parameters: {self.json_dumps(model_params, indent=2)}")
    # endif local path

    # This is safe because the _llama_from_pretrained() method will be called
    # synchronously by safe_load_model() and if the first time it fails it will be
    # called a second time.
    # Maybe future TODO: switch to counting the attempts instead of just checking
    # if this is the second call
    first_attempt_done = False

    def _load_llama_cpp_model():
      nonlocal first_attempt_done
      if first_attempt_done:
        # This means, this is the second attempt to load the model.
        # => The first attempt failed, so n_gpu_layers is switched to 0
        if model_params['n_gpu_layers'] != 0:
          self.P(f"Initial model loading attempt failed. Changing n_gpu_layers to 0 for safety.")
          model_params['n_gpu_layers'] = 0
        # endif layers offloaded to GPU
      first_attempt_done = True
      # endif not the first attempt
      return Llama(
        model_path=model_path,
        **model_params,
      )

    self.model = self.safe_load_model(
      load_model_method=_load_llama_cpp_model,
      model_id=safe_model_id,
      model_str_id=model_ref,
    )
    self._get_stop()
    self._apply_chat_template_kwargs()
    self.P("Model loaded successfully.")
    return

  # Keys the chat handler call already uses: a template variable must not shadow them.
  _HANDLER_PARAMS = frozenset({
    "llama", "messages", "functions", "function_call", "tools", "tool_choice", "temperature", "top_p",
    "top_k", "min_p", "typical_p", "stream", "stop", "seed", "response_format", "max_tokens",
    "presence_penalty", "frequency_penalty", "repeat_penalty", "tfs_z", "mirostat_mode", "mirostat_tau",
    "mirostat_eta", "model", "logits_processor", "grammar", "logit_bias", "logprobs", "top_logprobs",
    # Variables the Jinja chat formatter sets itself.
    "add_generation_prompt", "eos_token", "bos_token", "raise_exception", "strftime_now",
  })

  def _get_stop(self):
    stop = self.cfg_stop
    if stop is None or isinstance(stop, str):
      return stop
    if isinstance(stop, list) and all(isinstance(item, str) for item in stop):
      return stop
    raise ValueError("STOP must be a string or a list of strings.")

  def _apply_chat_template_kwargs(self):
    """Make CHAT_TEMPLATE_KWARGS reach the chat template.

    llama-cpp-python (0.3.28) `Llama.create_chat_completion` accepts no extra
    keyword arguments, but a Jinja chat handler (the model's own template,
    `chat_template*` format) renders the template with the ones it receives. So
    wrap the handler the model would use anyway. A built-in Python formatter
    (e.g. CHAT_FORMAT chatml) ignores them, so that combination is refused.
    """
    template_kwargs = self.cfg_chat_template_kwargs
    if not template_kwargs:
      return
    if not isinstance(template_kwargs, dict):
      raise ValueError("CHAT_TEMPLATE_KWARGS must be a mapping of template variables.")
    reserved = sorted(set(template_kwargs) & self._HANDLER_PARAMS)
    if reserved or not all(isinstance(key, str) for key in template_kwargs):
      raise ValueError(f"CHAT_TEMPLATE_KWARGS keys must be string template variables, not handler parameters {reserved}.")
    model = self.model
    if not str(model.chat_format).startswith("chat_template"):
      raise ValueError(
        f"CHAT_TEMPLATE_KWARGS needs the model's own Jinja template, but the chat format is {model.chat_format!r}; "
        "remove CHAT_FORMAT or CHAT_TEMPLATE_KWARGS."
      )
    inner = model.chat_handler or model._chat_handlers.get(model.chat_format)
    if inner is None:
      from llama_cpp import llama_chat_format
      inner = llama_chat_format.get_chat_completion_handler(model.chat_format)
    model.chat_handler = lambda **kwargs: inner(**{**template_kwargs, **kwargs})

  def maybe_add_context_to_messages(
      self,
      messages: list[dict],
      context: list or str = None
  ):
    if not isinstance(messages, list):
      self.maybe_exception("messages must be a list of {role, content} dicts")
    # endif messages type check
    if context is not None and isinstance(context, (list, str)) and len(context) > 0:
      if isinstance(context, str):
        context = [context]
      # endif context is str
      context = [c for c in context if isinstance(c, str) and len(c) > 0]
      # endif non-empty chat
    # endif context provided
    valid_messages = all(
      isinstance(m, dict) and LlmCT.ROLE_KEY in m and LlmCT.DATA_KEY in m
      for m in messages
    )
    if not valid_messages:
      msg = "Each message in `messages` must be a dict with `role` and `content` keys."
      if not self.cfg_redact_content_logs:
        msg = f"{msg} Invalid messages:\n{messages}"
      self.maybe_exception(msg)
    # endif valid messages
    if not isinstance(context, list) or len(context) == 0:
      return messages
    # endif empty context
    res, last_user_message, system_message = [], None, None
    for message in messages:
      role = message.get(LlmCT.ROLE_KEY, None)
      content = message.get(LlmCT.DATA_KEY, None)
      if role is None or content is None:
        msg = "Each message in `messages` must have a `role` and `content`."
        if not self.cfg_redact_content_logs:
          msg = f"{msg} Invalid message:\n{message}"
        self.maybe_exception(msg)
      # endif role/content check
      if role == LlmCT.SYSTEM_ROLE:
        system_message = message
      elif role == LlmCT.REQUEST_ROLE:
        if last_user_message is not None:
          res.append(last_user_message)
        # endif last user message
        last_user_message = message
      elif role == LlmCT.REPLY_ROLE:
        # assistant reply, so a new user message should come after this
        if last_user_message is not None:
          res.append(last_user_message)
          last_user_message = None
        # endif last user message
        res.append(message)
      # endif role check
    # endfor messages
    res = ([system_message] + res) if system_message is not None else res
    if last_user_message is not None:
      last_user_message_text = self.add_context_to_request(
        last_user_message[LlmCT.DATA_KEY],
        context
      )
      last_user_message[LlmCT.DATA_KEY] = last_user_message_text
      res.append(last_user_message)
    # endif last user message
    return res

  def _pre_process(self, inputs):
    lst_inputs = inputs.get('DATA', [])
    self.P(f"[DEBUG_LLM]Received {len(lst_inputs)} inputs for processing")

    predict_kwargs_lst = []
    messages_lst = []
    additional_lst = []
    valid_conditions = []
    process_methods = []
    relevant_input_ids = []
    cnt_total_inputs = len(lst_inputs)

    for i, inp in enumerate(lst_inputs):
      if self.check_relevant_input(inp):
        relevant_input_ids.append(i)
      else:
        continue

      jeeves_content = inp.get("JEEVES_CONTENT")
      jeeves_content = {
        (k.upper() if isinstance(k, str) else k): v
        for k, v in jeeves_content.items()
      }
      request_id = jeeves_content.get(LlmCT.REQUEST_ID, None)
      messages = jeeves_content.get(LlmCT.MESSAGES, [])
      temperature = jeeves_content.get(LlmCT.TEMPERATURE) or self.cfg_default_temperature
      top_p = jeeves_content.get(LlmCT.TOP_P) or self.cfg_default_top_p
      max_tokens = jeeves_content.get(LlmCT.MAX_TOKENS) or self.cfg_default_max_tokens
      repetition_penalty = jeeves_content.get("REPETITION_PENALTY", self.cfg_repetition_penalty)
      request_context = jeeves_content.get(LlmCT.CONTEXT, None)
      valid_condition = jeeves_content.get(LlmCT.VALID_CONDITION, None)
      process_method = jeeves_content.get(LlmCT.PROCESS_METHOD, None)
      response_format = jeeves_content.get(LlmCT.RESPONSE_FORMAT, self.get_default_response_format())
      top_k = jeeves_content.get("TOP_K", None)
      seed = jeeves_content.get("SEED", None)
      predict_kwargs = {
        'temperature': temperature,
        'top_p': top_p,
        'max_tokens': max_tokens,
        'repeat_penalty': repetition_penalty,
        'response_format': response_format,
      }
      if top_k is not None:
        predict_kwargs['top_k'] = top_k
      if seed is not None:
        predict_kwargs['seed'] = seed
      stop = self._get_stop()
      if stop:
        predict_kwargs['stop'] = stop
      predict_kwargs = self.process_predict_kwargs(predict_kwargs)
      if not isinstance(messages, list):
        msg = f"Each input must have a list of messages. Received {type(messages)}."
        if not self.cfg_redact_content_logs:
          msg = f"{msg} Input: {self.shorten_str(inp)}"
        self.maybe_exception(msg)
      # endif messages not list
      processed_messages = self.maybe_add_context_to_messages(
        messages=messages,
        context=request_context
      )
      messages_lst.append(processed_messages)
      predict_kwargs_lst.append(predict_kwargs)
      additional = {LlmCT.REQUEST_ID: request_id}
      if is_private_inference_input(inp):
        # A queued completion can reach an ordinary instance recreated on the same pipeline.
        additional[PRIVATE_INFERENCE] = True
      additional_lst.append(additional)
      valid_conditions.append(valid_condition)
      process_methods.append(process_method)
    # endfor lst_inputs

    return [
      predict_kwargs_lst,
      messages_lst,
      additional_lst,
      valid_conditions,
      process_methods,
      relevant_input_ids,
      cnt_total_inputs,
    ]

  def _predict(self, preprocessed_batch):
    [
      predict_kwargs_lst,
      messages_lst,
      additional_lst,
      valid_conditions,
      process_methods,
      relevant_input_ids,
      cnt_total_inputs,
    ] = preprocessed_batch

    results = [
      # (idx, valid, process_method, reply, full_output)
      (idx, valid_condition, process_methods[idx], None, None)
      for idx, valid_condition in enumerate(valid_conditions)
    ]
    obj_for_inference = [
      # original index, current index
      (idx, idx) for idx in range(len(valid_conditions))
    ]
    conditions_satisfied = False if len(valid_conditions) > 0 else True
    max_tries = 10
    tries = 0
    while not conditions_satisfied:
      reply_lst = []
      full_output_lst = []
      t0 = self.time()
      timings = []
      total_generated_tokens = 0
      for idx_orig, idx_curr in obj_for_inference:
        messages = messages_lst[idx_orig]
        predict_kwargs = predict_kwargs_lst[idx_orig]
        t1 = self.time()
        out = self.model.create_chat_completion(
          messages=messages,
          **predict_kwargs
        )
        elapsed = self.time() - t1
        timings.append(elapsed)
        reply = out["choices"][0]["message"]["content"]
        num_tokens_generated = out["usage"]["completion_tokens"]
        total_generated_tokens += num_tokens_generated
        reply_lst.append(reply)
        full_output_lst.append(out)
      # endfor obj_for_inference
      t_total = self.time() - t0
      curr_tps = total_generated_tokens / t_total if t_total > 0 else 0
      self._tps.append(curr_tps)
      self.P(f"Model ran at {curr_tps:.3f} tokens per second")

      invalid_objects = []
      tries += 1
      for idx_orig, idx_curr in obj_for_inference:
        valid_condition = results[idx_orig][1]
        process_method = results[idx_orig][2]
        current_text = reply_lst[idx_curr]
        full_output = full_output_lst[idx_curr]
        if self.cfg_redact_content_logs:
          self.P(
            f"Checking generated result {idx_orig}: "
            f"condition_configured={valid_condition is not None}, process_configured={process_method is not None}."
          )
        else:
          self.P(
            f"Checking condition for object {idx_orig}:\nvalid:`{valid_condition}`|"
            f"process:`{process_method}`|text:\n{current_text}"
          )
        current_text = self.maybe_process_text(current_text, process_method)
        if self.cfg_redact_content_logs:
          self.P(f"Processed generated result {idx_orig} (length={len(current_text)}).")
        else:
          self.P(f"Processed text:\n{current_text}")
        valid_text = (
            len(current_text) > 0
            and (
                valid_condition is None
                or self.check_condition(current_text, valid_condition)
            )
        )
        current_condition_satisfied = valid_text or (tries >= max_tries)
        if current_condition_satisfied:
          # If the condition is satisfied, we can save the result
          results[idx_orig] = (idx_orig, valid_condition, process_method, current_text, full_output)
        else:
          invalid_objects.append((idx_orig, len(invalid_objects)))
        # endif current condition satisfied
      # endfor obj_for_inference

      if len(invalid_objects) > 0 and tries < max_tries:
        obj_for_inference = invalid_objects
      else:
        conditions_satisfied = True
    # endwhile conditions_satisfied

    text_lst = [text for _, _, _, text, _ in results]
    full_output_lst = [full_output for _, _, _, _, full_output in results]
    dct_result = {
      LlmCT.PRMP: messages_lst,
      LlmCT.TEXT: text_lst,
      LlmCT.ADDITIONAL: additional_lst,
      "RELEVANT_IDS": relevant_input_ids,
      "TOTAL_INPUTS": cnt_total_inputs,
      LlmCT.FULL_OUTPUT: full_output_lst,
    }
    return dct_result

  def _post_process(self, preds_batch):
    # This method can be missing here, but is present in case
    # of future customizations.
    return super(LlamaCppBaseServingProcess, self)._post_process(preds_batch)
