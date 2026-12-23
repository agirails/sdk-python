"""
Delivery of a finished Level 0 job: COMMITTED -> IN_PROGRESS -> DELIVERED.

Nothing picks a Level 0 job up again once it is IN_PROGRESS: polling looks only
at INITIATED, and a request() timeout cancels only INITIATED or COMMITTED. So
the job starts moving only when its proof is ready, and if delivery then keeps
failing, the provider cancels it to return the escrow. The state is read again
before every step, because a write that raised may still have taken effect.
"""

from __future__ import annotations

import asyncio
from typing import Any, Optional

from agirails.errors import TransactionNotFoundError
from agirails.utils.logging import get_logger

_logger = get_logger(__name__)

_ATTEMPTS = 2
_DELIVERED_STATES = ("DELIVERED", "SETTLED", "DISPUTED")


async def _read_state(runtime: Any, tx_id: str) -> str:
    tx = await runtime.get_transaction(tx_id)
    if tx is None:
        raise TransactionNotFoundError(tx_id)
    state = tx["state"] if isinstance(tx, dict) else tx.state
    return str(getattr(state, "value", state))


async def deliver_or_refund(runtime: Any, tx_id: str, proof: str) -> None:
    """Deliver the job, or raise after trying to return its escrow."""
    last_error: Optional[Exception] = None

    for attempt in range(_ATTEMPTS):
        try:
            state = await _read_state(runtime, tx_id)
        except Exception as e:
            last_error = e
            continue

        if attempt > 0 and state in _DELIVERED_STATES:
            return
        if state not in ("COMMITTED", "IN_PROGRESS"):
            raise RuntimeError(f"Cannot deliver: transaction is {state}") from last_error

        try:
            if state == "COMMITTED":
                await runtime.transition_state(tx_id, "IN_PROGRESS")
            await runtime.transition_state(tx_id, "DELIVERED", proof=proof)
            return
        except (asyncio.TimeoutError, TimeoutError):
            _logger.error(
                "Delivery timed out but may still land; not retrying or cancelling",
                extra={"tx_id": tx_id[:18]},
            )
            raise
        except Exception as e:
            last_error = e

    if await _landed_or_refunded(runtime, tx_id) == "landed":
        return
    raise last_error or RuntimeError("Delivery failed")


async def _landed_or_refunded(runtime: Any, tx_id: str) -> str:
    try:
        state = await _read_state(runtime, tx_id)
    except Exception:
        _logger.error(
            "Delivery failed and its outcome is unknown; not cancelling",
            extra={"tx_id": tx_id[:18]},
        )
        return "unknown"

    if state in _DELIVERED_STATES:
        return "landed"
    if state == "IN_PROGRESS":
        try:
            await runtime.transition_state(tx_id, "CANCELLED")
        except Exception as e:
            _logger.error(
                f"Could not cancel an undelivered job, its escrow may still be locked: {e}",
                extra={"tx_id": tx_id[:18]},
            )
            return "locked"
    return "not delivered"
