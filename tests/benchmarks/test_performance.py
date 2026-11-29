"""
Performance Benchmarks for AGIRAILS Python SDK.

Uses pytest-benchmark for measuring execution time of critical operations.

Run benchmarks:
    pip install pytest-benchmark
    pytest tests/benchmarks/ -v --benchmark-only

Compare with previous run:
    pytest tests/benchmarks/ -v --benchmark-compare

Performance Targets:
    - Transaction creation (mock): <10ms
    - keccak256 hashing: <1ms per hash
    - JSON canonicalization: <1ms per object
    - EIP-712 signing: <10ms per signature
    - State validation: <0.1ms per check

Notes:
    - Benchmarks are skipped if pytest-benchmark is not installed
    - Use --benchmark-warmup=on for more accurate results
    - Use --benchmark-min-rounds=100 for statistically significant data
"""

import json
import secrets
import time
from typing import Any, Callable, Dict, Optional

import pytest

# Try to import benchmark - skip tests if not available
try:
    import pytest_benchmark
    from pytest_benchmark.fixture import BenchmarkFixture

    HAS_BENCHMARK = True
except ImportError:
    HAS_BENCHMARK = False
    BenchmarkFixture = Any  # type: ignore

pytestmark = pytest.mark.skipif(
    not HAS_BENCHMARK,
    reason="pytest-benchmark not installed: pip install pytest-benchmark",
)


# =============================================================================
# Fixtures
# =============================================================================


@pytest.fixture
def sample_transaction_params() -> Dict[str, Any]:
    """Sample transaction parameters for benchmarking."""
    return {
        "provider": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        "requester": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
        "amount": "1000000",  # 1 USDC
        "deadline": int(time.time()) + 3600,
        "dispute_window": 3600,
        "service_description": "test-service",
    }


@pytest.fixture
def sample_json_data() -> Dict[str, Any]:
    """Sample JSON data for canonicalization benchmarks."""
    return {
        "service": "ai-summarization",
        "input": "Long text to summarize...",
        "timestamp": 1700000000000,
        "nested": {
            "key1": "value1",
            "key2": 12345,
            "key3": True,
        },
    }


@pytest.fixture
def sample_delivery_proof_params() -> Dict[str, Any]:
    """Sample delivery proof parameters."""
    return {
        "transaction_id": "0x" + "a" * 64,
        "output_hash": "0x" + "b" * 64,
        "provider": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        "consumer": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
        "result_cid": "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG",
        "timestamp": int(time.time()),
        "nonce": 1,
        "chain_id": 84532,
    }


# =============================================================================
# Hashing Benchmarks
# =============================================================================


class TestHashingPerformance:
    """Benchmarks for hashing operations."""

    def test_keccak256_small_string(self, benchmark: BenchmarkFixture) -> None:
        """Benchmark keccak256 hashing of small string."""
        from agirails.types.message import compute_result_hash

        data = "Hello, World!"

        result = benchmark(compute_result_hash, data)

        assert result.startswith("0x")
        assert len(result) == 66

    def test_keccak256_large_json(self, benchmark: BenchmarkFixture) -> None:
        """Benchmark keccak256 hashing of large JSON object."""
        from agirails.types.message import compute_result_hash

        # ~1KB of data
        data = {
            "key_" + str(i): "value_" * 10 for i in range(50)
        }

        result = benchmark(compute_result_hash, data)

        assert result.startswith("0x")

    def test_keccak256_bytes(self, benchmark: BenchmarkFixture) -> None:
        """Benchmark keccak256 hashing of raw bytes (hex-encoded)."""
        from agirails.types.message import compute_result_hash

        data = secrets.token_bytes(1024).hex()  # 1KB of random bytes as hex string

        result = benchmark(compute_result_hash, data)

        assert result.startswith("0x")

    def test_service_hash_computation(
        self, benchmark: BenchmarkFixture, sample_json_data: Dict[str, Any]
    ) -> None:
        """Benchmark ServiceHash computation."""
        from agirails.utils.helpers import ServiceHash, ServiceMetadata

        metadata = ServiceMetadata(
            service=sample_json_data["service"],
            input=json.dumps(sample_json_data),
        )

        result = benchmark(ServiceHash.hash, metadata)

        assert result.startswith("0x")
        assert len(result) == 66


# =============================================================================
# JSON Canonicalization Benchmarks
# =============================================================================


class TestCanonicalJsonPerformance:
    """Benchmarks for JSON canonicalization."""

    def test_canonical_json_small(
        self, benchmark: BenchmarkFixture, sample_json_data: Dict[str, Any]
    ) -> None:
        """Benchmark canonical JSON serialization of small object."""
        from agirails.utils.canonical_json import canonical_json_dumps

        result = benchmark(canonical_json_dumps, sample_json_data)

        assert isinstance(result, str)
        assert "service" in result

    def test_canonical_json_large(self, benchmark: BenchmarkFixture) -> None:
        """Benchmark canonical JSON serialization of large object."""
        from agirails.utils.canonical_json import canonical_json_dumps

        # ~10KB of data
        data = {
            "items": [{"id": i, "name": f"item_{i}", "value": i * 1.5} for i in range(500)]
        }

        result = benchmark(canonical_json_dumps, data)

        assert isinstance(result, str)

    def test_canonical_json_deeply_nested(self, benchmark: BenchmarkFixture) -> None:
        """Benchmark canonical JSON with deeply nested structure."""
        from agirails.utils.canonical_json import canonical_json_dumps

        # Nested 10 levels deep
        data: Dict[str, Any] = {"value": "leaf"}
        for i in range(10):
            data = {"level": i, "child": data}

        result = benchmark(canonical_json_dumps, data)

        assert isinstance(result, str)


# =============================================================================
# State Machine Benchmarks
# =============================================================================


class TestStateMachinePerformance:
    """Benchmarks for state machine operations."""

    def test_state_transition_validation(self, benchmark: BenchmarkFixture) -> None:
        """Benchmark is_valid_transition check."""
        from agirails.runtime.types import State, is_valid_transition

        def check_all_transitions() -> int:
            """Check all possible state transitions."""
            valid_count = 0
            for from_state in State:
                for to_state in State:
                    if is_valid_transition(from_state, to_state):
                        valid_count += 1
            return valid_count

        result = benchmark(check_all_transitions)

        # Should have some valid transitions
        assert result > 0

    def test_terminal_state_check(self, benchmark: BenchmarkFixture) -> None:
        """Benchmark is_terminal_state check."""
        from agirails.runtime.types import State, is_terminal_state

        states = list(State)

        def check_all_terminal() -> int:
            return sum(1 for s in states if is_terminal_state(s))

        result = benchmark(check_all_terminal)

        # SETTLED and CANCELLED are terminal
        assert result == 2


# =============================================================================
# Builder Pattern Benchmarks
# =============================================================================


class TestBuilderPerformance:
    """Benchmarks for builder patterns."""

    def test_delivery_proof_builder(
        self, benchmark: BenchmarkFixture, sample_delivery_proof_params: Dict[str, Any]
    ) -> None:
        """Benchmark DeliveryProofBuilder.build()."""
        from agirails.builders.delivery_proof import DeliveryProofBuilder

        def build_proof() -> Any:
            return (
                DeliveryProofBuilder()
                .for_transaction(sample_delivery_proof_params["transaction_id"])
                .from_provider(sample_delivery_proof_params["provider"])
                .with_output({"result": "success"})
                .for_consumer(sample_delivery_proof_params["consumer"])
                .with_result_cid(sample_delivery_proof_params["result_cid"])
                .with_nonce(sample_delivery_proof_params["nonce"])
                .on_chain(sample_delivery_proof_params["chain_id"])
                .build()
            )

        result = benchmark(build_proof)

        assert result is not None
        assert result.tx_id == sample_delivery_proof_params["transaction_id"]

    def test_delivery_proof_builder_message(
        self, benchmark: BenchmarkFixture, sample_delivery_proof_params: Dict[str, Any]
    ) -> None:
        """Benchmark DeliveryProofBuilder.build_message()."""
        from agirails.builders.delivery_proof import DeliveryProofBuilder

        def build_message() -> Any:
            return (
                DeliveryProofBuilder()
                .for_transaction(sample_delivery_proof_params["transaction_id"])
                .from_provider(sample_delivery_proof_params["provider"])
                .with_output({"result": "success"})
                .for_consumer(sample_delivery_proof_params["consumer"])
                .with_result_cid(sample_delivery_proof_params["result_cid"])
                .with_nonce(sample_delivery_proof_params["nonce"])
                .on_chain(sample_delivery_proof_params["chain_id"])
                .build_message()
            )

        result = benchmark(build_message)

        assert result is not None
        assert result.tx_id == sample_delivery_proof_params["transaction_id"]

    def test_quote_builder(self, benchmark: BenchmarkFixture) -> None:
        """Benchmark QuoteBuilder.build()."""
        from agirails.builders.quote import LegacyQuoteBuilder as QuoteBuilder

        def build_quote() -> Any:
            return (
                QuoteBuilder()
                .for_transaction("0x" + "a" * 64)
                .from_provider("0x70997970C51812dc3A010C7d01b50e0d17dc79C8")
                .with_price(1000000)
                .with_estimated_time(300)
                .build()
            )

        result = benchmark(build_quote)

        assert result is not None
        assert result.price == 1000000


# =============================================================================
# Mock Runtime Benchmarks
# =============================================================================


class TestMockRuntimePerformance:
    """Benchmarks for MockRuntime operations."""

    @pytest.fixture
    def mock_runtime(self, tmp_path: Any) -> Any:
        """Create MockRuntime for benchmarking."""
        from agirails.runtime.mock_runtime import MockRuntime

        return MockRuntime(state_directory=str(tmp_path))

    def test_create_transaction(
        self, benchmark: BenchmarkFixture, mock_runtime: Any
    ) -> None:
        """Benchmark transaction creation in MockRuntime."""
        import asyncio

        from agirails.runtime.base import CreateTransactionParams

        loop = asyncio.new_event_loop()

        params = CreateTransactionParams(
            provider="0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
            requester="0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            amount="1000000",
            deadline=int(time.time()) + 3600,
            dispute_window=3600,
        )

        # MockRuntime persists the whole JSON store on every write, so each
        # create on a shared store costs more than the one before it. Free-form
        # calibration times the first, cheapest calls and then schedules
        # thousands of rounds on an ever-growing store. Start every round from
        # an empty, already-loaded store so each one times the same workload.
        def setup() -> Any:
            loop.run_until_complete(mock_runtime.reset())
            loop.run_until_complete(mock_runtime.get_transactions_by_provider(params.provider))
            return ({},), {}

        def create(created: Dict[str, str]) -> str:
            tx_id = loop.run_until_complete(mock_runtime.create_transaction(params))
            created["tx_id"] = tx_id
            return tx_id

        def verify(created: Dict[str, str]) -> None:
            # Every round must have persisted the transaction it timed; read it
            # back outside the timed region.
            tx = loop.run_until_complete(mock_runtime.get_transaction(created["tx_id"]))
            assert tx is not None
            assert tx.id == created["tx_id"]
            assert tx.provider.lower() == params.provider.lower()
            assert tx.requester.lower() == params.requester.lower()
            assert str(tx.amount) == params.amount

        try:
            result = benchmark.pedantic(
                create, setup=setup, teardown=verify, rounds=100, iterations=1
            )
        finally:
            loop.run_until_complete(loop.shutdown_default_executor())
            loop.close()

        assert result.startswith("0x")
        assert len(result) == 66

    def test_get_transaction(
        self, benchmark: BenchmarkFixture, mock_runtime: Any
    ) -> None:
        """Benchmark transaction retrieval."""
        import asyncio

        from agirails.runtime.base import CreateTransactionParams

        loop = asyncio.new_event_loop()

        # Create a transaction first
        params = CreateTransactionParams(
            provider="0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
            requester="0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            amount="1000000",
            deadline=int(time.time()) + 3600,
            dispute_window=3600,
        )
        tx_id = loop.run_until_complete(mock_runtime.create_transaction(params))

        def get() -> Any:
            return loop.run_until_complete(mock_runtime.get_transaction(tx_id))

        result = benchmark(get)

        loop.close()
        assert result is not None
        assert result.id == tx_id

    def test_state_transition(
        self, benchmark: BenchmarkFixture, mock_runtime: Any
    ) -> None:
        """Benchmark state transition."""
        import asyncio

        from agirails.runtime.base import CreateTransactionParams
        from agirails.runtime.types import State

        loop = asyncio.new_event_loop()

        # Calibrating repeated create+fund+transition on one JSON store grows
        # the dataset on every iteration, so later rounds measure a different
        # workload. Prepare a fresh one-transaction store outside the timer.
        params = CreateTransactionParams(
            provider="0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
            requester="0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            amount="1000000",
            deadline=int(time.time()) + 3600,
            dispute_window=3600,
        )

        def setup() -> Any:
            loop.run_until_complete(mock_runtime.reset())
            loop.run_until_complete(mock_runtime.mint_tokens(params.requester, "1000000000"))
            tid = loop.run_until_complete(mock_runtime.create_transaction(params))
            loop.run_until_complete(mock_runtime.link_escrow(tid, "1000000"))
            return (tid,), {}

        def measure(tid: str) -> None:
            loop.run_until_complete(mock_runtime.transition_state(tid, State.IN_PROGRESS))

        def verify(tid: str) -> None:
            tx = loop.run_until_complete(mock_runtime.get_transaction(tid))
            assert tx is not None and tx.state == State.IN_PROGRESS

        try:
            # A state mutation cannot be repeated on the same transaction.
            # Ten independent rounds time only the real transition; every
            # round checks the persisted outcome outside the timed region.
            benchmark.pedantic(measure, setup=setup, teardown=verify, rounds=10, iterations=1)
        finally:
            loop.run_until_complete(loop.shutdown_default_executor())
            loop.close()


# =============================================================================
# Security Utility Benchmarks
# =============================================================================


class TestSecurityPerformance:
    """Benchmarks for security utilities."""

    def test_timing_safe_equal(self, benchmark: BenchmarkFixture) -> None:
        """Benchmark timing-safe string comparison."""
        from agirails.utils.security import timing_safe_equal

        a = "0x" + "a" * 64
        b = "0x" + "a" * 64

        result = benchmark(timing_safe_equal, a, b)

        assert result is True

    def test_validate_path(self, benchmark: BenchmarkFixture) -> None:
        """Benchmark path validation."""
        from agirails.utils.security import validate_path

        base_path = "/home/user/data"
        user_path = "files/document.json"

        result = benchmark(validate_path, user_path, base_path)

        assert "document.json" in str(result)

    def test_validate_service_name(self, benchmark: BenchmarkFixture) -> None:
        """Benchmark service name validation."""
        from agirails.utils.security import validate_service_name

        name = "ai-summarization-v2"

        result = benchmark(validate_service_name, name)

        # validate_service_name returns the sanitized name string, not a boolean
        assert result == name

    def test_is_valid_address(self, benchmark: BenchmarkFixture) -> None:
        """Benchmark Ethereum address validation."""
        from agirails.utils.security import is_valid_address

        address = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"

        result = benchmark(is_valid_address, address)

        assert result is True

    def test_safe_json_parse(self, benchmark: BenchmarkFixture) -> None:
        """Benchmark safe JSON parsing."""
        from agirails.utils.security import safe_json_parse

        json_str = json.dumps({
            "key": "value",
            "nested": {"a": 1, "b": 2},
            "array": [1, 2, 3],
        })

        result = benchmark(safe_json_parse, json_str)

        assert result["key"] == "value"


# =============================================================================
# Rate Limiter Benchmarks
# =============================================================================


class TestRateLimiterPerformance:
    """Benchmarks for rate limiter."""

    def test_token_bucket_acquire(self, benchmark: BenchmarkFixture) -> None:
        """Benchmark token bucket acquire operation."""
        import asyncio

        from agirails.utils.security import TokenBucketRateLimiter

        loop = asyncio.new_event_loop()

        # Once the burst is spent, acquire() sleeps until the next token, so a
        # shared limiter turns the benchmark into a measurement of the rate
        # limit itself. Free-form calibration times the burst path and then
        # schedules over 100k rounds at the refill rate. Give every round a
        # fresh bucket, primed outside the timer so the timed call is the
        # steady non-blocking path and not first-use lock creation.
        def setup() -> Any:
            limiter = TokenBucketRateLimiter(max_rate=1000.0, burst_size=100)
            loop.run_until_complete(limiter.acquire())
            return (limiter,), {}

        def do_acquire(limiter: TokenBucketRateLimiter) -> bool:
            return loop.run_until_complete(limiter.acquire())

        try:
            result = benchmark.pedantic(do_acquire, setup=setup, rounds=100, iterations=1)
        finally:
            loop.close()
        # Should be able to acquire with high rate limit
        assert result is True

    def test_lru_cache_operations(self, benchmark: BenchmarkFixture) -> None:
        """Benchmark LRU cache get/set operations."""
        from agirails.utils.security import LRUCache

        cache: LRUCache[str, str] = LRUCache(max_size=1000)

        # Pre-populate
        for i in range(500):
            cache.set(f"key_{i}", f"value_{i}")

        def cache_ops() -> Optional[str]:
            # Mix of get and set
            key = f"key_{secrets.randbelow(1000)}"
            result = cache.get(key)
            cache.set(key, f"new_value")
            return result

        benchmark(cache_ops)


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--benchmark-only"])
