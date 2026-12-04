"""Bound policy waiting and outstanding work without giving policies authority."""

from __future__ import annotations

import math
import threading
from concurrent.futures import Future
from contextvars import copy_context

_SLOTS = threading.BoundedSemaphore(8)


def bounded_policy_call(callback, *args, timeout_s: float = 10.0):
    """A late result is discarded; this does not stop a model request already sent.

    Callbacks receive immutable inputs and no runtime mutation capability. Timed
    out daemon workers keep their slot until exit; exhausting eight slots pauses
    new work. Providers must also set transport deadlines and explicit budgets.
    """
    if not math.isfinite(timeout_s) or timeout_s <= 0:
        raise ValueError("policy timeout must be finite and positive")
    if not _SLOTS.acquire(blocking=False):
        raise TimeoutError("policy worker capacity exhausted")
    future = Future()
    context = copy_context()

    def invoke():
        try:
            future.set_result(context.run(callback, *args))
        except BaseException as exc:
            future.set_exception(exc)
        finally:
            _SLOTS.release()

    try:
        threading.Thread(target=invoke, daemon=True).start()
    except BaseException:
        _SLOTS.release()
        raise
    return future.result(timeout=timeout_s)
