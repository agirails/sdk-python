"""
Delivery path of the Level 0 Provider, on the real MockRuntime.

The transition check of the runtime stays active in every test. Failures and
races are injected around one chosen transition or read.
"""

import asyncio
import json
import threading
import time
from types import SimpleNamespace
from typing import Any, Callable, Optional

import pytest

from agirails import ACTPClient
from agirails.level0 import request
from agirails.level0.provider import Provider, ProviderConfig
from agirails.level0.request import RequestHandle, RequestOptions, RequestStatus
from agirails.runtime.base import CreateTransactionParams

REQUESTER = "0x" + "1" * 40
PROVIDER = "0x" + "2" * 40
AMOUNT = 1_000_000
START = 50_000_000


class Rig:
    """One funded, committed job and the provider that has to deliver it."""

    def __init__(self, client: Any, provider: Provider) -> None:
        self.client = client
        self.runtime = client.runtime
        self.provider = provider
        self.sent: list = []
        self.before: Optional[Callable[[str], Any]] = None
        self.after: Optional[Callable[[str], Any]] = None
        self.tx_id = ""
        self.start = 0
        self.real_transition = self.runtime.transition_state

        async def transition(tx_id: str, new_state: Any, proof: Optional[str] = None) -> None:
            name = getattr(new_state, "value", new_state)
            self.sent.append(name)
            if self.before:
                await self.before(name)
            await self.real_transition(tx_id, new_state, proof=proof)
            if self.after:
                await self.after(name)

        self.runtime.transition_state = transition

    async def commit(self) -> None:
        self.start = int(await self.runtime.get_balance(REQUESTER))
        self.tx_id = await self.runtime.create_transaction(
            CreateTransactionParams(
                provider=PROVIDER,
                requester=REQUESTER,
                amount=str(AMOUNT),
                deadline=self.runtime.time.now() + 3600,
                dispute_window=172800,
                service_description="svc",
            )
        )
        await self.runtime.link_escrow(self.tx_id, str(AMOUNT))

    async def run(self, handler: Optional[Callable[[Any], Any]] = None) -> None:
        self.provider._active_jobs.add(self.tx_id)
        tx = await self.runtime.get_transaction(self.tx_id)
        await self.provider._process_job(self.tx_id, tx, "svc", handler or (lambda _: {"ok": 1}))

    async def cancel_as_requester(self) -> None:
        await self.real_transition(self.tx_id, "CANCELLED")

    async def check(self, state: str, *, completed: bool, proof: bool) -> None:
        tx = await self.runtime.get_transaction(self.tx_id)
        assert tx.state.value == state
        assert bool(tx.delivery_proof) is proof
        refunded = state == "CANCELLED"
        assert int(await self.runtime.get_balance(REQUESTER)) == self.start - (
            0 if refunded else AMOUNT
        )
        assert int(await self.runtime.get_balance(PROVIDER)) == 0
        assert int(await self.runtime.get_escrow_balance(tx.escrow_id)) == (
            0 if refunded else AMOUNT
        )
        assert self.provider.stats["jobs_completed"] == int(completed)
        assert self.provider.stats["jobs_failed"] == int(not completed)
        assert not self.provider._active_jobs


@pytest.fixture
async def rig(tmp_path):
    client = await ACTPClient.create(
        mode="mock", requester_address=REQUESTER, state_directory=str(tmp_path)
    )
    await client.mint_tokens(REQUESTER, START)
    provider = Provider(config=ProviderConfig(address=PROVIDER, poll_interval=0.05), client=client)
    r = Rig(client, provider)
    await r.commit()
    return r


def fail_on(state: str, times: int = 99, error: type = OSError) -> Callable[[str], Any]:
    left = [times]

    async def hook(name: str) -> None:
        if name == state and left[0] > 0:
            left[0] -= 1
            raise error("injected")

    return hook


async def _request_through(client: Any, provider: Provider, handler: Any, timeout: int) -> Any:
    provider.register_service("svc", handler)
    await provider.start()
    try:
        return await request(
            "svc", input=None, budget=1, provider=PROVIDER, timeout=timeout, client=client
        )
    finally:
        await provider.stop()


async def test_provide_and_request_deliver_the_handler_result(tmp_path):
    client = await ACTPClient.create(
        mode="mock", requester_address=REQUESTER, state_directory=str(tmp_path)
    )
    await client.mint_tokens(REQUESTER, START)
    provider = Provider(config=ProviderConfig(address=PROVIDER, poll_interval=0.05), client=client)

    answer = {"answer": 42, "items": ["a", "b"]}
    result = await _request_through(client, provider, lambda _: answer, timeout=8000)

    assert result.result == answer
    (tx,) = await client.runtime.get_all_transactions()
    assert tx.state.value == "DELIVERED"
    assert json.loads(tx.delivery_proof)["result"] == answer
    assert provider.stats["jobs_completed"] == 1


@pytest.mark.parametrize("fault", ["handler raises", "result not serialisable"])
async def test_failed_work_is_refunded_when_the_request_times_out(tmp_path, fault):
    client = await ACTPClient.create(
        mode="mock", requester_address=REQUESTER, state_directory=str(tmp_path)
    )
    await client.mint_tokens(REQUESTER, START)
    before = await client.runtime.get_balance(REQUESTER)
    provider = Provider(config=ProviderConfig(address=PROVIDER, poll_interval=0.05), client=client)

    def handler(_: Any) -> Any:
        if fault == "handler raises":
            raise RuntimeError("boom")
        return {"bad": object()}

    with pytest.raises(Exception, match="timed out"):
        await _request_through(client, provider, handler, timeout=1500)

    (tx,) = await client.runtime.get_all_transactions()
    assert tx.state.value == "CANCELLED"
    assert not tx.delivery_proof
    assert await client.runtime.get_balance(REQUESTER) == before
    assert provider.stats["jobs_failed"] == 1


async def test_requester_cancels_while_the_handler_runs(rig):
    async def handler(_: Any) -> Any:
        await rig.cancel_as_requester()
        return {"ok": 1}

    await rig.run(handler)
    assert rig.sent == []
    await rig.check("CANCELLED", completed=False, proof=False)


@pytest.mark.parametrize("boundary", ["IN_PROGRESS", "DELIVERED"])
async def test_requester_cancels_between_the_state_read_and_the_write(rig, boundary):
    async def hook(name: str) -> None:
        if name == boundary and rig.sent.count(boundary) == 1:
            await rig.cancel_as_requester()

    rig.before = hook
    await rig.run()
    assert rig.sent[-1] == boundary
    await rig.check("CANCELLED", completed=False, proof=False)


async def test_cancel_after_delivery_is_rejected(rig):
    await rig.run()
    with pytest.raises(Exception, match="DELIVERED -> CANCELLED"):
        await rig.cancel_as_requester()
    assert rig.sent == ["IN_PROGRESS", "DELIVERED"]
    await rig.check("DELIVERED", completed=True, proof=True)


async def test_job_already_in_progress_is_only_delivered(rig):
    await rig.real_transition(rig.tx_id, "IN_PROGRESS")
    await rig.run()
    assert rig.sent == ["DELIVERED"]
    await rig.check("DELIVERED", completed=True, proof=True)


async def test_job_delivered_by_someone_else_is_not_claimed(rig):
    await rig.real_transition(rig.tx_id, "IN_PROGRESS")
    await rig.real_transition(rig.tx_id, "DELIVERED", proof="other")
    await rig.run()
    assert rig.sent == []
    await rig.check("DELIVERED", completed=False, proof=True)


@pytest.mark.parametrize("state", ["IN_PROGRESS", "DELIVERED"])
async def test_one_failed_write_is_retried(rig, state):
    rig.before = fail_on(state, times=1)
    await rig.run()
    await rig.check("DELIVERED", completed=True, proof=True)


async def test_delivery_that_keeps_failing_is_cancelled_and_refunded(rig):
    rig.before = fail_on("DELIVERED")
    await rig.run()
    assert rig.sent == ["IN_PROGRESS", "DELIVERED", "DELIVERED", "CANCELLED"]
    await rig.check("CANCELLED", completed=False, proof=False)


async def test_failed_start_leaves_the_job_for_the_requester_to_cancel(rig):
    rig.before = fail_on("IN_PROGRESS")
    await rig.run()
    assert rig.sent == ["IN_PROGRESS", "IN_PROGRESS"]
    await rig.check("COMMITTED", completed=False, proof=False)


async def test_failed_refund_is_reported(rig, monkeypatch):
    errors = []
    monkeypatch.setattr(
        "agirails.level0._delivery._logger.error", lambda msg, **_: errors.append(msg)
    )

    async def hook(name: str) -> None:
        if name in ("DELIVERED", "CANCELLED"):
            raise OSError("injected")

    rig.before = hook
    await rig.run()
    await rig.check("IN_PROGRESS", completed=False, proof=False)
    assert any("escrow may still be locked" in e for e in errors)


@pytest.mark.parametrize("attempt", [1, 2])
async def test_delivery_that_landed_but_raised_counts_as_delivered(rig, attempt):
    if attempt == 2:
        rig.before = fail_on("DELIVERED", times=1)
    rig.after = fail_on("DELIVERED")
    await rig.run()
    assert "CANCELLED" not in rig.sent
    await rig.check("DELIVERED", completed=True, proof=True)


async def _run_with_reads(rig: Rig, read: Callable[[], Any]) -> None:
    real = rig.runtime.get_transaction
    tx = await real(rig.tx_id)

    async def get_transaction(tx_id: str) -> Any:
        read()
        return await real(tx_id)

    rig.runtime.get_transaction = get_transaction
    rig.provider._active_jobs.add(rig.tx_id)
    try:
        await rig.provider._process_job(rig.tx_id, tx, "svc", lambda _: {"ok": 1})
    finally:
        rig.runtime.get_transaction = real


async def test_unreadable_state_sends_nothing(rig):
    def read() -> None:
        raise OSError("injected")

    await _run_with_reads(rig, read)
    assert rig.sent == []
    await rig.check("COMMITTED", completed=False, proof=False)


async def test_no_refund_while_the_final_state_is_unknown(rig, monkeypatch):
    errors = []
    monkeypatch.setattr(
        "agirails.level0._delivery._logger.error", lambda msg, **_: errors.append(msg)
    )
    reads = []

    def read() -> None:
        reads.append(1)
        if len(reads) == 3:
            raise OSError("injected")

    rig.before = fail_on("DELIVERED")
    await _run_with_reads(rig, read)
    assert rig.sent == ["IN_PROGRESS", "DELIVERED", "DELIVERED"]
    await rig.check("IN_PROGRESS", completed=False, proof=False)
    assert any("outcome is unknown" in e for e in errors)


async def test_missing_transaction_sends_nothing(rig):
    missing = "0x" + "9" * 64
    rig.provider._active_jobs.add(missing)
    tx = SimpleNamespace(service_description="svc")
    await rig.provider._process_job(missing, tx, "svc", lambda _: {"ok": 1})
    assert rig.sent == []
    await rig.check("COMMITTED", completed=False, proof=False)


def _make_write_outlive_its_timeout(rig: Rig, monkeypatch: Any, state: str) -> threading.Event:
    manager = rig.runtime._state_manager
    real_write = manager._write_file_atomic
    started = threading.Event()

    def slow_write(content: str) -> None:
        if json.loads(content)["transactions"][rig.tx_id]["state"] == state:
            started.set()
            time.sleep(0.6)
        real_write(content)

    monkeypatch.setattr(manager, "_write_file_atomic", slow_write)
    monkeypatch.setattr(manager, "_operation_timeout_s", 0.2)
    return started


@pytest.mark.parametrize("state", ["IN_PROGRESS", "DELIVERED"])
async def test_timed_out_write_that_landed_is_not_repeated(rig, monkeypatch, state):
    _make_write_outlive_its_timeout(rig, monkeypatch, state)
    await rig.run()
    assert rig.sent == ["IN_PROGRESS", "DELIVERED"]
    await rig.check("DELIVERED", completed=True, proof=True)


async def test_requester_cannot_cancel_under_a_timed_out_delivery(rig, monkeypatch):
    started = _make_write_outlive_its_timeout(rig, monkeypatch, "DELIVERED")
    job = asyncio.create_task(rig.run())
    assert await asyncio.to_thread(started.wait, 5)
    with pytest.raises(Exception, match="DELIVERED -> CANCELLED"):
        monkeypatch.setattr(rig.runtime._state_manager, "_operation_timeout_s", 5)
        await rig.cancel_as_requester()
    await job
    await rig.check("DELIVERED", completed=True, proof=True)


async def test_delivery_by_someone_else_after_a_failed_read_is_not_claimed(rig):
    await rig.real_transition(rig.tx_id, "IN_PROGRESS")
    await rig.real_transition(rig.tx_id, "DELIVERED", proof="other")
    reads = []

    def read() -> None:
        reads.append(1)
        if len(reads) == 1:
            raise OSError("injected")

    await _run_with_reads(rig, read)
    assert rig.sent == []
    await rig.check("DELIVERED", completed=False, proof=True)


async def test_request_shorter_than_its_poll_interval_returns_the_result(tmp_path):
    client = await ACTPClient.create(
        mode="mock", requester_address=REQUESTER, state_directory=str(tmp_path)
    )
    await client.mint_tokens(REQUESTER, START)
    provider = Provider(config=ProviderConfig(address=PROVIDER, poll_interval=0.05), client=client)

    async def handler(_: Any) -> Any:
        await asyncio.sleep(0.3)
        return {"ok": 1}

    result = await _request_through(client, provider, handler, timeout=1500)
    assert result.result == {"ok": 1}


@pytest.mark.parametrize("cancel_attempted", [False, True])
async def test_request_returns_a_delivery_it_first_sees_after_the_deadline(
    rig, monkeypatch, cancel_attempted
):
    handle = RequestHandle(rig.tx_id, "svc", RequestOptions(poll_interval=10), client=rig.client)
    real_check, real_cancel = handle.check_status, handle._try_cancel

    async def stale_check() -> RequestStatus:
        status = await real_check()
        monkeypatch.setattr(handle, "check_status", real_check)
        if not cancel_attempted:
            await rig.run()
        await asyncio.sleep(0.2)
        return status

    async def cancel_after_delivery() -> None:
        if cancel_attempted:
            await rig.run()
        await real_cancel()

    monkeypatch.setattr(handle, "check_status", stale_check)
    monkeypatch.setattr(handle, "_try_cancel", cancel_after_delivery)
    result = await handle.wait(timeout=100)
    assert result.result == {"ok": 1}
    assert handle.status is RequestStatus.DELIVERED
    await rig.check("DELIVERED", completed=True, proof=True)


async def test_request_still_times_out_and_refunds_unfinished_work(rig):
    handle = RequestHandle(rig.tx_id, "svc", RequestOptions(poll_interval=10), client=rig.client)
    with pytest.raises(Exception, match="timed out"):
        await handle.wait(timeout=50)
    assert handle.status is RequestStatus.TIMEOUT
    tx = await rig.runtime.get_transaction(rig.tx_id)
    assert tx.state.value == "CANCELLED"
    assert int(await rig.runtime.get_balance(REQUESTER)) == rig.start
