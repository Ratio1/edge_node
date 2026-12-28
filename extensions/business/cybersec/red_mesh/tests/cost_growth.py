"""Compare the cost of a small and a large input, so that a test of a slow pattern does not depend on the host."""

import math
import time


def assert_cost_grows_slowly(test, run, small, large, small_runs, limit=3, cpu_seconds=10):
  """`run(large)` costs less than `limit` times what `small_runs` calls of `run(small)` cost.

  With `small_runs` = how many times larger `large` is, a cost in proportion to the input gives about 1 and a
  quadratic one about `small_runs`. Both sides do the same work then, so a busy host slows both alike. It only ever
  adds time, so each side counts its cheapest round. Rounds are repeated while the limit is exceeded, up to
  `cpu_seconds`, and three times when a sample is shorter than a second: an interruption could hide the growth.
  """
  cheapest = {"small": math.inf, "large": math.inf}
  done = spent = 0
  while done < 3 or spent < cpu_seconds:
    for name, value, runs in (("small", small, small_runs), ("large", large, 1)):
      started = time.thread_time()
      for _ in range(runs):
        run(value)
      cost = time.thread_time() - started
      cheapest[name] = min(cheapest[name], cost)
      spent += cost
    done += 1
    if cheapest["large"] < limit * cheapest["small"] and (done >= 3 or cheapest["small"] > 1):
      return
  test.fail(f"{cheapest['large']:.3f} s of CPU time is not below {limit} * {cheapest['small']:.3f} s")
