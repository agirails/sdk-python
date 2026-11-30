"""IPFS CID format validation for values the SDK forwards on-chain.

``MAX_CID_LENGTH`` equals the BondEscalation contract's limit.
"""

from __future__ import annotations

import re
from typing import Any

from agirails.errors.storage import InvalidCIDError

CID_V0_PATTERN = re.compile(r"^Qm[1-9A-HJ-NP-Za-km-z]{44}$")
CID_V1_PATTERN = re.compile(r"^b[a-z2-7]{58,}$")

MAX_CID_LENGTH = 256


def validate_cid(cid: Any) -> bool:
    """
    Validate IPFS CID format (v0 or v1).

    The WHOLE string must be a CIDv0 (``Qm`` + 44 base58btc characters) or a
    CIDv1 in base32 (``b`` + at least 58 of ``[a-z2-7]``), at most
    :data:`MAX_CID_LENGTH` characters long. Surrounding whitespace, a trailing
    newline, paths, query strings and URI schemes are rejected.

    Args:
        cid: IPFS CID to validate

    Returns:
        True if valid CID format, False otherwise

    Example:
        >>> validate_cid("QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco")
        True
        >>> validate_cid("bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi")
        True
        >>> validate_cid("invalid-cid")
        False
    """
    if not isinstance(cid, str) or not cid:
        return False

    if len(cid) > MAX_CID_LENGTH:
        return False

    if CID_V0_PATTERN.fullmatch(cid):
        return True

    return bool(CID_V1_PATTERN.fullmatch(cid))


def ensure_valid_cid(cid: Any, field_name: str = "cid") -> str:
    """
    Raise :class:`InvalidCIDError` unless ``cid`` passes :func:`validate_cid`.

    Args:
        cid: IPFS CID to validate
        field_name: Name of the parameter being validated (reported in the error)

    Returns:
        The CID, unchanged

    Raises:
        InvalidCIDError: If the CID is missing, too long or malformed
    """
    if not isinstance(cid, str) or not cid:
        raise InvalidCIDError(str(cid), reason="CID is required", field=field_name)

    if len(cid) > MAX_CID_LENGTH:
        raise InvalidCIDError(
            f"{cid[:64]}...",
            reason=f"CID exceeds {MAX_CID_LENGTH} characters (got {len(cid)})",
            field=field_name,
        )

    if not validate_cid(cid):
        raise InvalidCIDError(
            cid,
            reason="Invalid CID format (expected CIDv0 Qm... or CIDv1 bafy...)",
            field=field_name,
        )

    return cid
