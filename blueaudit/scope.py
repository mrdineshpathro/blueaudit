"""Authorization and scope enforcement."""
from __future__ import annotations


class ScopeViolation(PermissionError):
    pass


def _norm(address: str) -> str:
    return address.strip().upper().replace("-", ":").replace(".", ":")


class AuthorizationScope:
    def __init__(self, owned_addresses: set[str], authorized_addresses: set[str]) -> None:
        self.owned_addresses = {_norm(a) for a in owned_addresses}
        self.authorized_addresses = {_norm(a) for a in authorized_addresses}

    def is_authorized(self, address: str) -> bool:
        norm = _norm(address)
        return norm in self.owned_addresses or norm in self.authorized_addresses

    def is_owned(self, address: str) -> bool:
        return _norm(address) in self.owned_addresses

    def require_authorized(self, address: str, active: bool = True) -> None:
        if not active:
            return
        if not self.is_authorized(address):
            raise ScopeViolation(
                f"Address {address!r} is not in owned_addresses or authorized_addresses. "
                "Active auditing requires explicit authorization for the target."
            )
