"""Brand helpers; the catalogue itself lives in :mod:`phishguard.catalog`."""

from __future__ import annotations

from typing import Dict, Iterable, Optional

from .catalog import DEFAULT_BRANDS, EXACT_ONLY_LABELS, Brand

__all__ = [
    "DEFAULT_BRANDS",
    "EXACT_ONLY_LABELS",
    "Brand",
    "build_index",
    "lookup_known",
    "make_brand",
]


def make_brand(domain: str) -> Brand:
    """Build a protected brand from one of the user's own domains."""
    domain = domain.strip().lower().strip(".")
    label = domain.split(".")[-2] if "." in domain else domain
    return Brand(domain, (label,), frozenset({domain}))


def build_index(brands: Iterable[Brand]) -> Dict[str, Brand]:
    """Map every genuine domain to its brand."""
    index: Dict[str, Brand] = {}
    for brand in brands:
        for domain in brand.domains:
            index.setdefault(domain, brand)
    return index


def lookup_known(host: str, index: Dict[str, Brand]) -> Optional[Brand]:
    """Return the brand that owns ``host`` (or one of its parents), if any."""
    labels = host.lower().strip(".").split(".")
    for i in range(len(labels) - 1):
        brand = index.get(".".join(labels[i:]))
        if brand is not None:
            return brand
    return index.get(".".join(labels))
