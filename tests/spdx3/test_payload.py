# SPDX-FileCopyrightText: 2023 spdx contributors
#
# SPDX-License-Identifier: Apache-2.0
import pytest

from spdx_tools.spdx3.model import LifecycleScopeType, Relationship, RelationshipType
from spdx_tools.spdx3.model.software import SoftwareDependencyRelationship
from spdx_tools.spdx3.payload import Payload


def _payload_with_dependencies() -> Payload:
    payload = Payload()
    payload.add_element(
        SoftwareDependencyRelationship(
            "https://some.namespace#SPDXRef-Relationship-1",
            "https://some.namespace#SPDXRef-Package-A",
            RelationshipType.DEPENDS_ON,
            ["https://some.namespace#SPDXRef-Package-C", "https://some.namespace#SPDXRef-Package-B"],
            scope=LifecycleScopeType.RUNTIME,
        )
    )
    payload.add_element(
        SoftwareDependencyRelationship(
            "https://some.namespace#SPDXRef-Relationship-2",
            "https://some.namespace#SPDXRef-Package-A",
            RelationshipType.DEPENDS_ON,
            ["https://some.namespace#SPDXRef-Package-B"],
            scope=LifecycleScopeType.DEVELOPMENT,
        )
    )
    payload.add_element(
        SoftwareDependencyRelationship(
            "https://some.namespace#SPDXRef-Relationship-3",
            "https://some.namespace#SPDXRef-Package-A",
            RelationshipType.DEPENDS_ON,
            ["https://some.namespace#SPDXRef-Package-D"],
        )
    )
    # a relationship of another type and a dependency of another origin must not be queried
    payload.add_element(
        Relationship(
            "https://some.namespace#SPDXRef-Relationship-4",
            "https://some.namespace#SPDXRef-Package-A",
            RelationshipType.CONTAINS,
            ["https://some.namespace#SPDXRef-Package-E"],
        )
    )
    payload.add_element(
        SoftwareDependencyRelationship(
            "https://some.namespace#SPDXRef-Relationship-5",
            "https://some.namespace#SPDXRef-Package-B",
            RelationshipType.DEPENDS_ON,
            ["https://some.namespace#SPDXRef-Package-A"],
            scope=LifecycleScopeType.RUNTIME,
        )
    )
    return payload


def test_dependency_targets_returns_sorted_deduplicated_targets():
    payload = _payload_with_dependencies()
    payload.add_element(
        SoftwareDependencyRelationship(
            "https://some.namespace#SPDXRef-Relationship-6",
            "https://some.namespace#SPDXRef-Package-A",
            RelationshipType.DEPENDS_ON,
            ["https://some.namespace#SPDXRef-Package-B", "https://some.namespace#SPDXRef-Package-C"],
            scope=LifecycleScopeType.RUNTIME,
        )
    )

    assert payload.dependency_targets(
        "https://some.namespace#SPDXRef-Package-A", scope=LifecycleScopeType.RUNTIME
    ) == [
        "https://some.namespace#SPDXRef-Package-B",
        "https://some.namespace#SPDXRef-Package-C",
    ]


def test_dependency_targets_filters_by_scope():
    payload = _payload_with_dependencies()

    assert payload.dependency_targets(
        "https://some.namespace#SPDXRef-Package-A", scope=LifecycleScopeType.DEVELOPMENT
    ) == ["https://some.namespace#SPDXRef-Package-B"]
    # None only queries dependencies without a scope
    assert payload.dependency_targets("https://some.namespace#SPDXRef-Package-A", scope=None) == [
        "https://some.namespace#SPDXRef-Package-D"
    ]


def test_dependency_targets_without_match_returns_empty_list():
    payload = _payload_with_dependencies()

    assert payload.dependency_targets("https://some.namespace#SPDXRef-Package-C", scope=None) == []
    assert payload.dependency_targets("https://some.namespace#SPDXRef-Unknown", scope=None) == []
    assert Payload().dependency_targets("https://some.namespace#SPDXRef-Package-A", scope=None) == []


def test_dependency_targets_rejects_unsupported_scope():
    payload = _payload_with_dependencies()

    for unsupported_scope in [
        LifecycleScopeType.BUILD,
        LifecycleScopeType.TEST,
        LifecycleScopeType.DESIGN,
        LifecycleScopeType.OTHER,
        "RUNTIME",
        "runtime",
        0,
    ]:
        with pytest.raises(ValueError):
            payload.dependency_targets("https://some.namespace#SPDXRef-Package-A", scope=unsupported_scope)
