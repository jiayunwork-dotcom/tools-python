# SPDX-FileCopyrightText: 2023 spdx contributors
#
# SPDX-License-Identifier: Apache-2.0
from beartype.typing import Dict, List, Optional

from spdx_tools.spdx3.model import Element, LifecycleScopedRelationship, LifecycleScopeType, RelationshipType


class Payload:
    _spdx_id_map: Dict[str, Element]

    def __init__(self, spdx_id_map: Dict[str, Element] | None = None):
        self._spdx_id_map = spdx_id_map if spdx_id_map else {}

    def add_element(self, element: Element):
        self._spdx_id_map[element.spdx_id] = element

    def get_element(self, spdx_id: str) -> Element:
        return self._spdx_id_map[spdx_id]

    def get_full_map(self) -> Dict[str, Element]:
        return self._spdx_id_map

    def dependency_targets(self, from_id: str, *, scope: Optional[LifecycleScopeType] = None) -> List[str]:
        """Query the payload for dependencies of the element with the given (full) ``from_id``.

        Returns the de-duplicated, lexicographically sorted list of target element IDs of all
        DEPENDS_ON relationships that originate from ``from_id`` and carry the given lifecycle
        ``scope``. Only ``LifecycleScopeType.DEVELOPMENT``, ``LifecycleScopeType.RUNTIME`` and
        ``None`` are supported as ``scope``; ``None`` only matches dependencies without a scope.
        If nothing matches, an empty list is returned.

        Usage:
            payload = bump_spdx_document(spdx2_document)
            runtime_deps = payload.dependency_targets(
                "https://some.namespace#SPDXRef-Package", scope=LifecycleScopeType.RUNTIME
            )
        """
        if scope not in (LifecycleScopeType.DEVELOPMENT, LifecycleScopeType.RUNTIME, None):
            raise ValueError(
                f"Unsupported scope {scope!r}: only LifecycleScopeType.DEVELOPMENT, "
                "LifecycleScopeType.RUNTIME and None are supported."
            )

        targets = set()
        for element in self._spdx_id_map.values():
            if (
                isinstance(element, LifecycleScopedRelationship)
                and element.relationship_type == RelationshipType.DEPENDS_ON
                and element.from_element == from_id
                and element.scope == scope
            ):
                targets.update(element.to)

        return sorted(targets)
