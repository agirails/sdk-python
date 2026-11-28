# PARITY: sdk-js/tests/dispute-cid-validation.test.ts
"""
CID validation on the dispute escalation path.

Consumes the shared cross-SDK fixture
``test-vectors/dispute/cid-validation-vectors.json`` (byte-identical to the TS
copy). For every call that forwards a CID to BondEscalation, and for each CID
field:

  - every ``accept`` vector reaches the contract call (mock), and
  - every ``reject`` vector raises :class:`InvalidCIDError` naming the field
    BEFORE any calldata build, contract read, approve or send is recorded.

Also checks :func:`validate_cid` directly against every vector.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

import pytest
from web3 import Web3

from agirails.dispute.bond_escalation import BondEscalationClient
from agirails.dispute.uma_helper import UMA_BOND, UMAHelper
from agirails.errors.storage import InvalidCIDError
from agirails.types.dispute import (
    AIRuling,
    Ruling,
    compute_evidence_ref_hash,
    compute_reasoning_ref_hash,
)
from agirails.utils.validation import validate_cid

_ROOT = Path(__file__).resolve().parents[2]
VECTORS = json.loads(
    (_ROOT / "test-vectors" / "dispute" / "cid-validation-vectors.json").read_text()
)
ACCEPT: List[Tuple[str, str]] = [(v["name"], v["cid"]) for v in VECTORS["accept"]]
REJECT: List[Tuple[str, str]] = [(v["name"], v["cid"]) for v in VECTORS["reject"]]

_ABI_DIR = _ROOT / "src" / "agirails" / "abis"
_REF_BOND = Web3().eth.contract(abi=json.loads((_ABI_DIR / "bond_escalation.json").read_text()))
_REF_OOV3 = Web3().eth.contract(
    abi=json.loads((_ABI_DIR / "i_optimistic_oracle_v3.json").read_text())
)
_REF_USDC = Web3().eth.contract(abi=json.loads((_ABI_DIR / "usdc.json").read_text()))

VALID_EVIDENCE = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
VALID_REASONING = "QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco"
DISPUTE_ID = "0x1234567890123456789012345678901234567890123456789012345678901234"
ASSERTION_ID = "0xaaaa0000000000000000000000000000000000000000000000000000000000aa"
DISPUTER = "0x000000000000000000000000000000000000bEEF"
BOND_ADDR = "0x000000000000000000000000000000000000BE11"
OOV3_ADDR = "0x2aBf1Bd76655de80eDB3086114315Eec75AF500c"
USDC_ADDR = "0x000000000000000000000000000000000000C0dc"

FIELDS = ["evidence_cid", "reasoning_cid"]

# (target, kind, method, args); kind is "encode" | "send" | "read".
Recorded = Tuple[str, str, str, Tuple[Any, ...]]


class _Fn:
    """Records a send when called, or a read when ``.call()`` is awaited."""

    def __init__(self, sink: List[Recorded], target: str, name: str, read_value: Any):
        self._sink = sink
        self._target = target
        self._name = name
        self._read_value = read_value
        self._args: Tuple[Any, ...] = ()

    def __call__(self, *args: Any) -> _Fn:
        self._args = args
        if self._read_value is None:
            self._sink.append((self._target, "send", self._name, args))
        return self

    async def call(self) -> Any:
        self._sink.append((self._target, "read", self._name, self._args))
        return self._read_value

    def __await__(self):  # type: ignore[no-untyped-def]
        async def _coro() -> bytes:
            return b"\xaa" * 32

        return _coro().__await__()


class _Functions:
    def __init__(self, sink: List[Recorded], target: str, reads: Dict[str, Any]):
        self._sink = sink
        self._target = target
        self._reads = reads

    def __getattr__(self, name: str) -> _Fn:
        return _Fn(self._sink, self._target, name, self._reads.get(name))


class _RecordingContract:
    def __init__(
        self,
        sink: List[Recorded],
        target: str,
        ref: Any,
        address: str,
        reads: Optional[Dict[str, Any]] = None,
    ):
        self._sink = sink
        self._target = target
        self._ref = ref
        self.address = address
        self.functions = _Functions(sink, target, reads or {})

    def encode_abi(self, *, abi_element_identifier: str, args: List[Any]) -> str:
        self._sink.append((self._target, "encode", abi_element_identifier, tuple(args)))
        return self._ref.encode_abi(abi_element_identifier=abi_element_identifier, args=args)


async def _run_submit_ai_ruling(evidence_cid: str, reasoning_cid: str, sink: List[Recorded]) -> Any:
    contract = _RecordingContract(sink, "bondEscalation", _REF_BOND, BOND_ADDR)
    client = BondEscalationClient(contract, address=BOND_ADDR)
    reasoning_hash = "0x" + "11" * 32
    bundle_hash = "0x" + "22" * 32
    # Refs are derived from the SAME CIDs, so without validation the call
    # would reach the contract.
    ruling = AIRuling(
        dispute_id=DISPUTE_ID,
        ruling=Ruling.REQUESTER_WINS,
        confidence=9500,
        split_bps=0,
        timestamp=1700000000,
        reasoning_hash=reasoning_hash,
        bundle_hash=bundle_hash,
        evidence_ref_hash=compute_evidence_ref_hash(bundle_hash, evidence_cid),
        reasoning_ref_hash=compute_reasoning_ref_hash(reasoning_hash, reasoning_cid),
    )
    return await client.submit_ai_ruling(ruling, ["0x" + "ab" * 65], evidence_cid, reasoning_cid)


async def _run_escalate_to_uma(evidence_cid: str, reasoning_cid: str, sink: List[Recorded]) -> Any:
    contract = _RecordingContract(sink, "bondEscalation", _REF_BOND, BOND_ADDR)
    client = BondEscalationClient(contract, address=BOND_ADDR)
    return await client.escalate_to_uma(DISPUTE_ID, evidence_cid, reasoning_cid)


async def _run_requester_force_dvm(
    evidence_cid: str, reasoning_cid: str, sink: List[Recorded]
) -> Any:
    bond = _RecordingContract(
        sink,
        "bondEscalation",
        _REF_BOND,
        BOND_ADDR,
        reads={"disputeToAssertion": bytes.fromhex(ASSERTION_ID[2:])},
    )
    oov3 = _RecordingContract(
        sink, "oov3", _REF_OOV3, OOV3_ADDR, reads={"getMinimumBond": UMA_BOND}
    )
    usdc = _RecordingContract(sink, "usdc", _REF_USDC, USDC_ADDR)
    helper = UMAHelper(
        bond,
        oov3,
        usdc,
        bond_escalation_address=BOND_ADDR,
        oov3_address=OOV3_ADDR,
        usdc_address=USDC_ADDR,
    )
    return await helper.requester_force_dvm(DISPUTE_ID, evidence_cid, reasoning_cid, DISPUTER)


Runner = Callable[[str, str, List[Recorded]], Awaitable[Any]]

# (entry name, runner, contract method the CIDs are sent with)
ENTRIES: List[Tuple[str, Runner, str]] = [
    ("BondEscalationClient.submit_ai_ruling", _run_submit_ai_ruling, "submitAIRuling"),
    ("BondEscalationClient.escalate_to_uma", _run_escalate_to_uma, "escalateToUMA"),
    ("UMAHelper.requester_force_dvm", _run_requester_force_dvm, "escalateToUMA"),
]
_ENTRY_IDS = [e[0] for e in ENTRIES]


def _cids_for(field: str, cid: str) -> Tuple[str, str]:
    if field == "evidence_cid":
        return cid, VALID_REASONING
    return VALID_EVIDENCE, cid


def test_vector_file_is_well_formed() -> None:
    from agirails.utils.validation import MAX_CID_LENGTH

    assert VECTORS["version"] == 1
    assert VECTORS["maxLength"] == MAX_CID_LENGTH == 256
    assert ACCEPT and REJECT
    assert {VALID_EVIDENCE, VALID_REASONING} <= {cid for _n, cid in ACCEPT}


# ---------------------------------------------------------------------------
# validate_cid / ensure_valid_cid over every vector
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name,cid", ACCEPT, ids=[n for n, _c in ACCEPT])
def test_validate_cid_accepts(name: str, cid: str) -> None:
    assert validate_cid(cid) is True


@pytest.mark.parametrize("name,cid", REJECT, ids=[n for n, _c in REJECT])
def test_validate_cid_rejects(name: str, cid: str) -> None:
    assert validate_cid(cid) is False


@pytest.mark.parametrize("name,cid", REJECT, ids=[n for n, _c in REJECT])
def test_ensure_valid_cid_raises_with_field(name: str, cid: str) -> None:
    from agirails.utils.validation import ensure_valid_cid

    with pytest.raises(InvalidCIDError) as exc_info:
        ensure_valid_cid(cid, "evidence_cid")
    assert exc_info.value.details["field"] == "evidence_cid"
    assert "evidence_cid" in str(exc_info.value)


@pytest.mark.parametrize("bad", [None, 123, b"QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco"])
def test_validate_cid_rejects_non_strings(bad: Any) -> None:
    assert validate_cid(bad) is False


# ---------------------------------------------------------------------------
# Every call that forwards a CID to BondEscalation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("entry", ENTRIES, ids=_ENTRY_IDS)
@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("name,cid", ACCEPT, ids=[n for n, _c in ACCEPT])
async def test_accepted_cid_reaches_contract_call(
    entry: Tuple[str, Runner, str], field: str, name: str, cid: str
) -> None:
    _entry_name, run, sent_method = entry
    sink: List[Recorded] = []
    evidence_cid, reasoning_cid = _cids_for(field, cid)
    await run(evidence_cid, reasoning_cid, sink)
    sent = [r for r in sink if r[1] == "send" and r[2] == sent_method]
    assert len(sent) == 1
    assert evidence_cid in sent[0][3]
    assert reasoning_cid in sent[0][3]


@pytest.mark.parametrize("entry", ENTRIES, ids=_ENTRY_IDS)
@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("name,cid", REJECT, ids=[n for n, _c in REJECT])
async def test_rejected_cid_raises_before_any_contract_activity(
    entry: Tuple[str, Runner, str], field: str, name: str, cid: str
) -> None:
    _entry_name, run, _sent_method = entry
    sink: List[Recorded] = []
    evidence_cid, reasoning_cid = _cids_for(field, cid)
    with pytest.raises(InvalidCIDError) as exc_info:
        await run(evidence_cid, reasoning_cid, sink)
    assert exc_info.value.details["field"] == field
    assert field in str(exc_info.value)
    assert sink == []
