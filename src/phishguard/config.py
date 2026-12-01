"""Analysis options shared by all analyzers."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

from .brands import DEFAULT_BRANDS, Brand, build_index


@dataclass
class Options:
    """Knobs for an analysis run.

    The ``resolver``, ``rdap_lookup``, ``tls_probe`` and ``now`` hooks exist so
    tests (and embedders) can replace the network and the clock.
    """

    brands: Tuple[Brand, ...] = DEFAULT_BRANDS
    online: bool = False
    tls: bool = False
    timeout: float = 5.0
    max_urls: int = 100
    resolver: Optional[Callable[[str], Optional[List[str]]]] = None
    rdap_lookup: Optional[Callable[[str], Optional[datetime]]] = None
    tls_probe: Optional[Callable[[str, str], Dict[str, Any]]] = None
    now: Optional[Callable[[], datetime]] = None
    _index: Optional[Dict[str, Brand]] = field(default=None, repr=False)
    _cache: Dict[Any, Any] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if self.tls:
            self.online = True

    @property
    def index(self) -> Dict[str, Brand]:
        if self._index is None:
            self._index = build_index(self.brands)
        return self._index
