# SPDX-FileCopyrightText: 2026 spdx contributors
#
# SPDX-License-Identifier: Apache-2.0
"""Tests for Document.public_dependency_view."""
import os
from datetime import datetime
from typing import Dict, List, Set, Tuple

import pytest

from spdx_tools.spdx.model import (
    Actor,
    ActorType,
    CreationInfo,
    Document,
    Package,
    Relationship,
    RelationshipType,
    SpdxNoAssertion,
)
from spdx_tools.spdx.parser.parse_anything import parse_file
from spdx_tools.spdx.public_dependency_view import (
    TRANSIT_ID_PATTERN,
    dependency_reaches,
    extract_package_dependency_graph,
)

FIXTURE_FILE = os.path.join(os.path.dirname(__file__), "..", "data", "PublicDependencyGraph-v2.3.spdx.json")

PUBLIC_IDS = [
    "SPDXRef-PublicAlpha",
    "SPDXRef-PublicBeta",
    "SPDXRef-PublicGamma",
    "SPDXRef-PublicDelta",
]
INTERNAL_IDS = [
    "SPDXRef-InternalCore",
    "SPDXRef-InternalRuntime",
    "SPDXRef-InternalCycleA",
    "SPDXRef-InternalCycleB",
]
ALL_FIXTURE_PACKAGE_IDS = PUBLIC_IDS + INTERNAL_IDS
DOCUMENT_ID = "SPDXRef-DOCUMENT"


@pytest.fixture(scope="module")
def fixture_source() -> Document:
    return parse_file(os.path.abspath(FIXTURE_FILE))


def reachability_pairs(document: Document, public_ids: List[str]) -> Dict[Tuple[str, str], bool]:
    """Independent reachability computation over the document's package DEPENDS_ON graph."""
    adjacency, _ = extract_package_dependency_graph(document)
    return {
        (start, target): dependency_reaches(adjacency, start, target)
        for start in public_ids
        for target in public_ids
        if start != target
    }


def test_fixture_source_is_valid_and_has_expected_graph(fixture_source: Document):
    from spdx_tools.spdx.validation.document_validator import validate_full_spdx_document

    assert fixture_source.creation_info.spdx_version == "SPDX-2.3"
    assert validate_full_spdx_document(fixture_source) == []

    adjacency, package_ids = extract_package_dependency_graph(fixture_source)
    assert set(PUBLIC_IDS) <= package_ids
    assert set(INTERNAL_IDS) <= package_ids
    # the shuffled, duplicated direct public edge is present exactly once in the graph set
    assert "SPDXRef-PublicBeta" in adjacency["SPDXRef-PublicAlpha"]
    assert "SPDXRef-PublicGamma" in adjacency["SPDXRef-PublicBeta"]
    # the internal cycle is present
    assert "SPDXRef-InternalCycleA" in adjacency["SPDXRef-InternalCycleB"]
    assert "SPDXRef-InternalCycleB" in adjacency["SPDXRef-InternalCycleA"]
    # distractors are excluded: the external endpoint is not a package edge target
    assert all("DocumentRef-InternalBuild:SPDXRef-BuildTool" not in targets for targets in adjacency.values())
    # the file-origin edge is excluded because its origin is not a package
    assert "SPDXRef-InternalSource" not in adjacency


def test_view_returns_independent_new_document(fixture_source: Document):
    source_relationship_count = len(fixture_source.relationships)
    view = fixture_source.public_dependency_view(PUBLIC_IDS)

    assert isinstance(view, Document)
    assert view is not fixture_source
    # generating the view did not change the source
    assert len(fixture_source.relationships) == source_relationship_count
    assert len(fixture_source.packages) == len(ALL_FIXTURE_PACKAGE_IDS)
    assert fixture_source.creation_info.creator_comment is not None
    assert fixture_source.creation_info.document_comment is not None
    assert fixture_source.creation_info.external_document_refs != []


def test_view_packages_are_public_packages_and_transits(fixture_source: Document):
    view = fixture_source.public_dependency_view(PUBLIC_IDS)
    view_packages_by_id = {package.spdx_id: package for package in view.packages}

    assert set(view_packages_by_id) == set(PUBLIC_IDS) | {
        "SPDXRef-Transit-1",
        "SPDXRef-Transit-2",
        "SPDXRef-Transit-3",
        "SPDXRef-Transit-4",
    }

    source_packages_by_id = {package.spdx_id: package for package in fixture_source.packages}
    for public_id in PUBLIC_IDS:
        package = view_packages_by_id[public_id]
        assert package.name == source_packages_by_id[public_id].name
        assert package.files_analyzed is False
        assert isinstance(package.download_location, SpdxNoAssertion)
        # only id, name, files_analyzed and download_location are filled
        assert package.version is None
        assert package.supplier is None
        assert package.license_declared is None
        assert package.comment is None
        assert package.checksums == []
        assert package.external_references == []
        assert package.attribution_texts == []

    transit_packages = [package for package in view.packages if TRANSIT_ID_PATTERN.match(package.spdx_id)]
    assert len(transit_packages) == len(INTERNAL_IDS)
    source_package_ids = {package.spdx_id for package in fixture_source.packages}
    transit_numbers: Set[int] = set()
    for package in transit_packages:
        assert package.name == "transit"
        assert package.files_analyzed is False
        assert isinstance(package.download_location, SpdxNoAssertion)
        assert package.version is None and package.comment is None and package.checksums == []
        suffix = package.spdx_id.removeprefix("SPDXRef-Transit-")
        transit_numbers.add(int(suffix))
        assert package.spdx_id not in source_package_ids
    assert transit_numbers == {1, 2, 3, 4}
    # transit IDs are unique
    assert len({package.spdx_id for package in transit_packages}) == len(transit_packages)


def test_view_inherits_creation_info_but_clears_fields(fixture_source: Document):
    view = fixture_source.public_dependency_view(PUBLIC_IDS)
    source_ci = fixture_source.creation_info
    view_ci = view.creation_info

    assert view_ci is not source_ci
    assert view_ci.spdx_version == source_ci.spdx_version == "SPDX-2.3"
    assert view_ci.spdx_id == source_ci.spdx_id
    assert view_ci.name == source_ci.name
    assert view_ci.document_namespace == source_ci.document_namespace
    assert view_ci.data_license == source_ci.data_license
    assert view_ci.creators == source_ci.creators
    assert view_ci.created == source_ci.created
    assert view_ci.license_list_version == source_ci.license_list_version
    # the three fields are cleared
    assert view_ci.creator_comment is None
    assert view_ci.document_comment is None
    assert view_ci.external_document_refs == []
    # the source creation info was not mutated
    assert source_ci.creator_comment is not None
    assert source_ci.document_comment is not None
    assert len(source_ci.external_document_refs) == 1


def test_view_other_collections_are_empty(fixture_source: Document):
    assert fixture_source.files != []
    assert fixture_source.annotations != []
    view = fixture_source.public_dependency_view(PUBLIC_IDS)

    assert view.files == []
    assert view.snippets == []
    assert view.annotations == []
    assert view.extracted_licensing_info == []


def test_view_relationships_are_restricted_and_comment_free(fixture_source: Document):
    view = fixture_source.public_dependency_view(PUBLIC_IDS)

    describes = [r for r in view.relationships if r.relationship_type is RelationshipType.DESCRIBES]
    depends_on = [r for r in view.relationships if r.relationship_type is RelationshipType.DEPENDS_ON]
    other = [
        r
        for r in view.relationships
        if r.relationship_type not in (RelationshipType.DESCRIBES, RelationshipType.DEPENDS_ON)
    ]

    assert other == []
    assert all(relationship.comment is None for relationship in view.relationships)

    assert {(r.spdx_element_id, r.related_spdx_element_id) for r in describes} == {
        (DOCUMENT_ID, public_id) for public_id in PUBLIC_IDS
    }
    assert len(describes) == len(PUBLIC_IDS)
    assert all(r.spdx_element_id == DOCUMENT_ID for r in describes)

    view_package_ids = {package.spdx_id for package in view.packages}
    for relationship in depends_on:
        assert isinstance(relationship.spdx_element_id, str)
        assert isinstance(relationship.related_spdx_element_id, str)
        assert relationship.spdx_element_id in view_package_ids
        assert relationship.related_spdx_element_id in view_package_ids

    # the original direct public edges are preserved and duplicates collapsed to one edge each
    edge_set = {(r.spdx_element_id, r.related_spdx_element_id) for r in depends_on}
    assert (
        "SPDXRef-PublicAlpha",
        "SPDXRef-PublicBeta",
    ) in edge_set  # duplicated twice in the source
    assert ("SPDXRef-PublicBeta", "SPDXRef-PublicGamma") in edge_set
    assert len(depends_on) == len(edge_set)  # no duplicate edges
    assert len(depends_on) == 10  # 11 source entries with Alpha->Beta duplicated


def test_view_reachability_matches_source_for_all_public_pairs(fixture_source: Document):
    view = fixture_source.public_dependency_view(PUBLIC_IDS)
    source_reachability = reachability_pairs(fixture_source, PUBLIC_IDS)
    view_reachability = reachability_pairs(view, PUBLIC_IDS)

    assert view_reachability == source_reachability

    # concrete facts of the fixture graph
    assert source_reachability[("SPDXRef-PublicAlpha", "SPDXRef-PublicBeta")] is True  # direct + via internals
    assert source_reachability[("SPDXRef-PublicAlpha", "SPDXRef-PublicGamma")] is True  # Alpha -> Beta -> Gamma
    assert source_reachability[("SPDXRef-PublicBeta", "SPDXRef-PublicGamma")] is True
    # Gamma reaches Beta through the internal cycle path Gamma -> CycleA <-> CycleB -> Beta
    assert source_reachability[("SPDXRef-PublicGamma", "SPDXRef-PublicBeta")] is True
    # the isolated public package Delta is not connected in either direction
    assert source_reachability[("SPDXRef-PublicDelta", "SPDXRef-PublicAlpha")] is False
    assert source_reachability[("SPDXRef-PublicAlpha", "SPDXRef-PublicDelta")] is False
    assert source_reachability[("SPDXRef-PublicGamma", "SPDXRef-PublicDelta")] is False


def test_mutating_view_does_not_affect_source_or_other_views(fixture_source: Document):
    view = fixture_source.public_dependency_view(PUBLIC_IDS)
    original_alpha_name = fixture_source.packages[0].name

    view.packages[0].name = "mutated name"
    view.packages.append(
        Package(
            spdx_id="SPDXRef-Extra",
            name="extra",
            download_location=SpdxNoAssertion(),
            files_analyzed=False,
        )
    )
    view.relationships.append(Relationship(DOCUMENT_ID, RelationshipType.DESCRIBES, "SPDXRef-PublicDelta"))
    view.creation_info.name = "mutated document name"

    assert fixture_source.packages[0].name == original_alpha_name
    assert all(p.spdx_id != "SPDXRef-Extra" for p in fixture_source.packages)
    assert fixture_source.creation_info.name == "Public Dependency Graph Fixture"

    other_view = fixture_source.public_dependency_view(PUBLIC_IDS)
    assert all(p.name != "mutated name" for p in other_view.packages)
    assert all(p.spdx_id != "SPDXRef-Extra" for p in other_view.packages)
    assert other_view.creation_info.name == "Public Dependency Graph Fixture"
    assert (
        sum(
            1
            for r in other_view.relationships
            if r.relationship_type is RelationshipType.DESCRIBES and r.related_spdx_element_id == "SPDXRef-PublicDelta"
        )
        == 1
    )


def test_invalid_source_version_raises_value_error(fixture_source: Document):
    wrong_version = CreationInfo(
        spdx_version="SPDX-2.2",
        spdx_id=DOCUMENT_ID,
        name="wrong version",
        document_namespace="https://example.com/ns",
        creators=[Actor(ActorType.PERSON, "Tester")],
        created=datetime(2026, 12, 4),
    )
    source_22 = Document(
        creation_info=wrong_version, packages=fixture_source.packages, relationships=fixture_source.relationships
    )
    with pytest.raises(ValueError, match="SPDX 2.3"):
        source_22.public_dependency_view(PUBLIC_IDS)

    wrong_version_23_string = CreationInfo(
        spdx_version="SPDX2.3",
        spdx_id=DOCUMENT_ID,
        name="wrong version string",
        document_namespace="https://example.com/ns",
        creators=[Actor(ActorType.PERSON, "Tester")],
        created=datetime(2026, 12, 4),
    )
    source_bad_version = Document(creation_info=wrong_version_23_string)
    with pytest.raises(ValueError):
        source_bad_version.public_dependency_view(PUBLIC_IDS)


@pytest.mark.parametrize(
    "bad_public_ids",
    [
        [],
        ["SPDXRef-DoesNotExist"],
        ["SPDXRef-PublicAlpha", "SPDXRef-PublicAlpha"],
        ["SPDXRef-PublicAlpha", 123],
        "SPDXRef-PublicAlpha",
        ("SPDXRef-PublicAlpha",),
        None,
    ],
)
def test_invalid_public_ids_raise_value_error(fixture_source: Document, bad_public_ids):
    with pytest.raises(ValueError):
        fixture_source.public_dependency_view(bad_public_ids)


# ---------------------------------------------------------------------------
# Synthetic graphs: chains without direct edges, cycles, ordering/duplicates,
# transit ID collisions and public IDs that already use the transit prefix.
# ---------------------------------------------------------------------------


def make_document(packages: List[Package], relationships: List[Relationship], version: str = "SPDX-2.3") -> Document:
    creation_info = CreationInfo(
        spdx_version=version,
        spdx_id=DOCUMENT_ID,
        name="synthetic",
        document_namespace="https://example.com/synthetic",
        creators=[Actor(ActorType.PERSON, "Tester")],
        created=datetime(2026, 1, 1),
        creator_comment="cc",
        document_comment="dc",
    )
    return Document(creation_info=creation_info, packages=packages, relationships=relationships)


def minimal_package(spdx_id: str, name: str) -> Package:
    return Package(
        spdx_id=spdx_id,
        name=name,
        download_location="https://example.com/" + spdx_id,
        files_analyzed=True,
    )


def depends_on(origin: str, target: str) -> Relationship:
    return Relationship(origin, RelationshipType.DEPENDS_ON, target)


def describes(public_id: str) -> Relationship:
    return Relationship(DOCUMENT_ID, RelationshipType.DESCRIBES, public_id)


def test_chain_through_internal_uses_transits_and_preserves_reachability():
    public_a = minimal_package("SPDXRef-A", "a")
    public_b = minimal_package("SPDXRef-B", "b")
    internal_i = minimal_package("SPDXRef-I", "internal")
    source = make_document(
        [public_a, public_b, internal_i],
        [
            describes("SPDXRef-A"),
            describes("SPDXRef-B"),
            describes("SPDXRef-I"),
            depends_on("SPDXRef-A", "SPDXRef-I"),
            depends_on("SPDXRef-I", "SPDXRef-B"),
        ],
    )

    view = source.public_dependency_view(["SPDXRef-A", "SPDXRef-B"])
    ids = {p.spdx_id for p in view.packages}
    assert ids == {"SPDXRef-A", "SPDXRef-B", "SPDXRef-Transit-1"}
    transit = next(p for p in view.packages if p.spdx_id.startswith("SPDXRef-Transit-"))
    assert transit.name == "transit"
    edge_set = {
        (r.spdx_element_id, r.related_spdx_element_id)
        for r in view.relationships
        if r.relationship_type is RelationshipType.DEPENDS_ON
    }
    assert edge_set == {
        ("SPDXRef-A", "SPDXRef-Transit-1"),
        ("SPDXRef-Transit-1", "SPDXRef-B"),
    }
    assert reachability_pairs(view, ["SPDXRef-A", "SPDXRef-B"]) == {
        ("SPDXRef-A", "SPDXRef-B"): True,
        ("SPDXRef-B", "SPDXRef-A"): False,
    }


def test_public_only_graph_needs_no_transits_and_keeps_direct_edges_dedup():
    packages = [
        minimal_package("SPDXRef-A", "a"),
        minimal_package("SPDXRef-B", "b"),
        minimal_package("SPDXRef-C", "c"),
    ]
    relationships = [
        describes("SPDXRef-A"),
        describes("SPDXRef-B"),
        describes("SPDXRef-C"),
        depends_on("SPDXRef-A", "SPDXRef-B"),
        depends_on("SPDXRef-B", "SPDXRef-C"),
        depends_on("SPDXRef-A", "SPDXRef-B"),  # duplicate
    ]
    source = make_document(packages, relationships)
    view = source.public_dependency_view(["SPDXRef-A", "SPDXRef-B", "SPDXRef-C"])

    assert {p.spdx_id for p in view.packages} == {"SPDXRef-A", "SPDXRef-B", "SPDXRef-C"}
    edge_set = {
        (r.spdx_element_id, r.related_spdx_element_id)
        for r in view.relationships
        if r.relationship_type is RelationshipType.DEPENDS_ON
    }
    assert edge_set == {("SPDXRef-A", "SPDXRef-B"), ("SPDXRef-B", "SPDXRef-C")}


def test_internal_cycle_and_shuffled_duplicate_order_are_handled():
    packages = [
        minimal_package("SPDXRef-P", "p"),
        minimal_package("SPDXRef-X", "x"),
        minimal_package("SPDXRef-Y", "y"),
        minimal_package("SPDXRef-Q", "q"),
    ]
    base_edges = [
        ("SPDXRef-P", "SPDXRef-X"),
        ("SPDXRef-X", "SPDXRef-Y"),
        ("SPDXRef-Y", "SPDXRef-X"),  # cycle between X and Y
        ("SPDXRef-Y", "SPDXRef-Q"),
    ]
    ordered_relationships = [describes(pid) for pid in ["SPDXRef-P", "SPDXRef-Q", "SPDXRef-X", "SPDXRef-Y"]]
    ordered_relationships += [depends_on(o, t) for o, t in base_edges]

    shuffled_relationships = [
        describes("SPDXRef-Q"),
        describes("SPDXRef-P"),
        describes("SPDXRef-Y"),
        describes("SPDXRef-X"),
    ]
    shuffled_edges = list(reversed(base_edges)) + [base_edges[0], base_edges[0]]  # reversed + duplicate
    shuffled_relationships += [depends_on(o, t) for o, t in shuffled_edges]

    source_ordered = make_document(packages, ordered_relationships)
    source_shuffled = make_document(packages, shuffled_relationships)

    public_ids = ["SPDXRef-P", "SPDXRef-Q"]
    view_ordered = source_ordered.public_dependency_view(public_ids)
    view_shuffled = source_shuffled.public_dependency_view(public_ids)

    expected_reachability = {("SPDXRef-P", "SPDXRef-Q"): True, ("SPDXRef-Q", "SPDXRef-P"): False}
    assert reachability_pairs(view_ordered, public_ids) == expected_reachability
    assert reachability_pairs(view_shuffled, public_ids) == expected_reachability

    edges_ordered = {
        (r.spdx_element_id, r.related_spdx_element_id)
        for r in view_ordered.relationships
        if r.relationship_type is RelationshipType.DEPENDS_ON
    }
    edges_shuffled = {
        (r.spdx_element_id, r.related_spdx_element_id)
        for r in view_shuffled.relationships
        if r.relationship_type is RelationshipType.DEPENDS_ON
    }
    assert edges_ordered == edges_shuffled
    # the cycle survives as a cycle between the two transit packages
    transit_ids = sorted(p.spdx_id for p in view_ordered.packages if TRANSIT_ID_PATTERN.match(p.spdx_id))
    assert len(transit_ids) == 2
    transit_edges = {
        (o, t) for o, t in edges_ordered if o.startswith("SPDXRef-Transit-") and t.startswith("SPDXRef-Transit-")
    }
    assert len(transit_edges) == 2  # X -> Y and Y -> X


def test_transit_ids_avoid_source_package_id_collisions():
    # an internal source package already uses the first transit-style ID
    collision_internal = Package(
        spdx_id="SPDXRef-Transit-1",
        name="sneaky-internal",
        download_location="https://example.com/collision",
        files_analyzed=True,
    )
    public_a = minimal_package("SPDXRef-A", "a")
    public_b = minimal_package("SPDXRef-B", "b")
    source = make_document(
        [public_a, public_b, collision_internal],
        [
            describes("SPDXRef-A"),
            describes("SPDXRef-B"),
            describes("SPDXRef-Transit-1"),
            depends_on("SPDXRef-A", "SPDXRef-Transit-1"),
            depends_on("SPDXRef-Transit-1", "SPDXRef-B"),
        ],
    )

    view = source.public_dependency_view(["SPDXRef-A", "SPDXRef-B"])
    view_ids = {p.spdx_id for p in view.packages}
    assert "SPDXRef-Transit-1" not in view_ids  # the colliding source id is hidden/renamed
    generated_transits = [pid for pid in view_ids if TRANSIT_ID_PATTERN.match(pid) and pid != "SPDXRef-Transit-1"]
    assert generated_transits == ["SPDXRef-Transit-2"]
    assert dependency_reaches(extract_package_dependency_graph(view)[0], "SPDXRef-A", "SPDXRef-B")


def test_public_package_may_use_transit_style_id_and_keeps_its_name():
    public_transit_style = Package(
        spdx_id="SPDXRef-Transit-9",
        name="actually-public",
        download_location="https://example.com/public-transit-style",
        files_analyzed=True,
    )
    public_b = minimal_package("SPDXRef-B", "b")
    source = make_document(
        [public_transit_style, public_b],
        [describes("SPDXRef-Transit-9"), describes("SPDXRef-B"), depends_on("SPDXRef-Transit-9", "SPDXRef-B")],
    )

    view = source.public_dependency_view(["SPDXRef-Transit-9", "SPDXRef-B"])
    by_id = {p.spdx_id: p for p in view.packages}
    assert by_id["SPDXRef-Transit-9"].name == "actually-public"
    assert by_id["SPDXRef-Transit-9"].files_analyzed is False
    assert isinstance(by_id["SPDXRef-Transit-9"].download_location, SpdxNoAssertion)
    # no extra transit packages are created when all packages are public
    assert len(view.packages) == 2
