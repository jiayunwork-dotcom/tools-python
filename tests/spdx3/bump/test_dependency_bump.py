# SPDX-FileCopyrightText: 2023 spdx contributors
#
# SPDX-License-Identifier: Apache-2.0
import copy
import json

from spdx_tools.spdx3.bump_from_spdx2.spdx_document import bump_spdx_document
from spdx_tools.spdx3.model import LifecycleScopeType, RelationshipType, SpdxDocument
from spdx_tools.spdx3.model.software import SoftwareDependencyRelationship
from spdx_tools.spdx3.payload import Payload
from spdx_tools.spdx3.writer.json_ld.json_ld_writer import write_payload
from spdx_tools.spdx.model import RelationshipType as Spdx2_RelationshipType
from spdx_tools.spdx.model import SpdxNoAssertion
from tests.spdx.fixtures import document_fixture, package_fixture, relationship_fixture

NAMESPACE = "https://some.namespace"  # document_namespace of the creation_info_fixture
PACKAGE_A = "SPDXRef-Package-A"
PACKAGE_B = "SPDXRef-Package-B"
PACKAGE_C = "SPDXRef-Package-C"


def _full_id(spdx_id: str) -> str:
    return f"{NAMESPACE}#{spdx_id}"


def _dependency_document(relationships):
    return document_fixture(
        packages=[
            package_fixture(spdx_id=PACKAGE_A),
            package_fixture(spdx_id=PACKAGE_B),
            package_fixture(spdx_id=PACKAGE_C),
        ],
        files=[],
        snippets=[],
        annotations=[],
        relationships=relationships,
        extracted_licensing_info=[],
    )


def _software_dependency_relationships(payload: Payload):
    return [
        element for element in payload.get_full_map().values() if isinstance(element, SoftwareDependencyRelationship)
    ]


def test_dependency_bump_direction_scope_and_comment():
    document = _dependency_document(
        [
            # the related (right-hand) package depends on the originating (left-hand) one
            relationship_fixture(PACKAGE_A, Spdx2_RelationshipType.DEV_DEPENDENCY_OF, PACKAGE_B, comment="dev"),
            relationship_fixture(PACKAGE_A, Spdx2_RelationshipType.RUNTIME_DEPENDENCY_OF, PACKAGE_B, comment="run"),
            # the originating (left-hand) package depends on the related (right-hand) one
            relationship_fixture(PACKAGE_A, Spdx2_RelationshipType.DEPENDS_ON, PACKAGE_B, comment="plain"),
        ]
    )

    payload = bump_spdx_document(document)

    relationships = _software_dependency_relationships(payload)
    assert len(relationships) == 3
    by_comment = {relationship.comment: relationship for relationship in relationships}

    dev_dependency = by_comment["dev"]
    assert dev_dependency.from_element == _full_id(PACKAGE_B)
    assert dev_dependency.to == [_full_id(PACKAGE_A)]
    assert dev_dependency.relationship_type == RelationshipType.DEPENDS_ON
    assert dev_dependency.scope == LifecycleScopeType.DEVELOPMENT

    runtime_dependency = by_comment["run"]
    assert runtime_dependency.from_element == _full_id(PACKAGE_B)
    assert runtime_dependency.to == [_full_id(PACKAGE_A)]
    assert runtime_dependency.relationship_type == RelationshipType.DEPENDS_ON
    assert runtime_dependency.scope == LifecycleScopeType.RUNTIME

    plain_dependency = by_comment["plain"]
    assert plain_dependency.from_element == _full_id(PACKAGE_A)
    assert plain_dependency.to == [_full_id(PACKAGE_B)]
    assert plain_dependency.relationship_type == RelationshipType.DEPENDS_ON
    assert plain_dependency.scope is None


def test_dependency_bump_deduplicates_and_merges_targets():
    document = _dependency_document(
        [
            relationship_fixture(PACKAGE_A, Spdx2_RelationshipType.DEPENDS_ON, PACKAGE_B, comment=None),
            # a repeated declaration is only converted once, an empty comment counts as no comment
            relationship_fixture(PACKAGE_A, Spdx2_RelationshipType.DEPENDS_ON, PACKAGE_B, comment=""),
            # targets sharing dependent, scope and comment are merged into a single relationship
            relationship_fixture(PACKAGE_A, Spdx2_RelationshipType.DEPENDS_ON, PACKAGE_C, comment=""),
            # a different comment leads to a separate relationship
            relationship_fixture(PACKAGE_A, Spdx2_RelationshipType.DEPENDS_ON, PACKAGE_B, comment="note"),
        ]
    )

    payload = bump_spdx_document(document)

    relationships = _software_dependency_relationships(payload)
    assert len(relationships) == 2
    by_comment = {relationship.comment: relationship for relationship in relationships}

    merged_dependency = by_comment[None]
    assert merged_dependency.from_element == _full_id(PACKAGE_A)
    assert merged_dependency.to == [_full_id(PACKAGE_B), _full_id(PACKAGE_C)]
    assert merged_dependency.scope is None

    commented_dependency = by_comment["note"]
    assert commented_dependency.to == [_full_id(PACKAGE_B)]


def test_dependency_bump_only_converts_dependencies_between_own_packages():
    document = _dependency_document(
        [
            # converted, both elements are packages of the document
            relationship_fixture(PACKAGE_A, Spdx2_RelationshipType.DEPENDS_ON, PACKAGE_B, comment=None),
            # not converted: the target is not a package of the document
            relationship_fixture(PACKAGE_A, Spdx2_RelationshipType.DEPENDS_ON, "SPDXRef-File", comment="file"),
            # not converted: the origin is not a package of the document
            relationship_fixture("SPDXRef-DOCUMENT", Spdx2_RelationshipType.DEPENDS_ON, PACKAGE_A, comment="doc"),
            # not converted: the target is not a concrete element of the document
            relationship_fixture(PACKAGE_A, Spdx2_RelationshipType.DEPENDS_ON, SpdxNoAssertion(), comment="none"),
            # not converted: not one of the three dependency types handled specially
            relationship_fixture(PACKAGE_A, Spdx2_RelationshipType.DYNAMIC_LINK, PACKAGE_B, comment="link"),
        ]
    )

    payload = bump_spdx_document(document)

    # the first relationship takes the new code path with a content-derived id, all other
    # relationships are converted as before with a counter-based id
    assert payload.get_element(f"{NAMESPACE}#SPDXRef-Relationship-1").to == [_full_id("SPDXRef-File")]
    assert payload.get_element(f"{NAMESPACE}#SPDXRef-Relationship-2").from_element == _full_id("SPDXRef-DOCUMENT")
    assert payload.get_element(f"{NAMESPACE}#SPDXRef-Relationship-3").to == []
    assert payload.get_element(f"{NAMESPACE}#SPDXRef-Relationship-4").to == [_full_id(PACKAGE_B)]

    local_dependencies = [
        relationship
        for relationship in _software_dependency_relationships(payload)
        if relationship.from_element == _full_id(PACKAGE_A)
        and relationship.to == [_full_id(PACKAGE_B)]
        and relationship.scope is None
        and relationship.software_linkage is None
    ]
    assert len(local_dependencies) == 1


def test_dependency_bump_output_is_stable_for_reordered_repeated_and_extended_input():
    base_relationships = [
        relationship_fixture(PACKAGE_A, Spdx2_RelationshipType.DEPENDS_ON, PACKAGE_B, comment=None),
        relationship_fixture(PACKAGE_A, Spdx2_RelationshipType.RUNTIME_DEPENDENCY_OF, PACKAGE_B, comment=None),
        relationship_fixture(PACKAGE_A, Spdx2_RelationshipType.DEV_DEPENDENCY_OF, PACKAGE_C, comment="dev"),
    ]
    base_payload = bump_spdx_document(_dependency_document(base_relationships))

    extended_relationships = (
        # reordering the input and repeating declarations must not change the output
        list(reversed(base_relationships))
        + base_relationships
        # adding declarations with a different dependent or scope must not change the existing output
        + [
            relationship_fixture(PACKAGE_B, Spdx2_RelationshipType.DEPENDS_ON, PACKAGE_C, comment=None),
            relationship_fixture(PACKAGE_C, Spdx2_RelationshipType.RUNTIME_DEPENDENCY_OF, PACKAGE_A, comment=None),
        ]
    )
    extended_payload = bump_spdx_document(_dependency_document(extended_relationships))

    base_dependencies = _software_dependency_relationships(base_payload)
    assert len(base_dependencies) == 3
    extended_dependencies = _software_dependency_relationships(extended_payload)
    assert len(extended_dependencies) == 5

    extended_by_id = {relationship.spdx_id: relationship for relationship in extended_dependencies}
    for relationship in base_dependencies:
        assert relationship.spdx_id in extended_by_id
        assert set(extended_by_id[relationship.spdx_id].to) == set(relationship.to)

    # all generated spdx_ids are unique, so no converted relationship is lost in the payload
    all_ids = list(extended_payload.get_full_map())
    assert len(all_ids) == len(set(all_ids))


def test_dependency_bump_does_not_modify_the_document():
    document = _dependency_document(
        [
            relationship_fixture(PACKAGE_A, Spdx2_RelationshipType.DEPENDS_ON, PACKAGE_B, comment=""),
            relationship_fixture(PACKAGE_B, Spdx2_RelationshipType.DEV_DEPENDENCY_OF, PACKAGE_A, comment=None),
        ]
    )
    document_before = copy.deepcopy(document)

    bump_spdx_document(document)

    assert document == document_before


def test_spdx_document_element_references_the_dependency_relationships():
    document = _dependency_document(
        [
            relationship_fixture(PACKAGE_A, Spdx2_RelationshipType.DEPENDS_ON, PACKAGE_B, comment=None),
            relationship_fixture(PACKAGE_A, Spdx2_RelationshipType.RUNTIME_DEPENDENCY_OF, PACKAGE_B, comment=None),
        ]
    )

    payload = bump_spdx_document(document)

    spdx_document = payload.get_element(f"{NAMESPACE}#SPDXRef-DOCUMENT")
    assert isinstance(spdx_document, SpdxDocument)
    dependency_ids = {relationship.spdx_id for relationship in _software_dependency_relationships(payload)}
    assert dependency_ids
    assert dependency_ids.issubset(set(spdx_document.element))


def test_dependency_query_usage_and_consistency_with_json_ld_graph(tmp_path):
    # usage: bump an SPDX 2 document, then query the converted dependencies on the payload
    document = _dependency_document(
        [
            relationship_fixture(PACKAGE_A, Spdx2_RelationshipType.DEPENDS_ON, PACKAGE_B, comment=None),
            relationship_fixture(PACKAGE_A, Spdx2_RelationshipType.DEPENDS_ON, PACKAGE_C, comment=None),
            relationship_fixture(PACKAGE_B, Spdx2_RelationshipType.RUNTIME_DEPENDENCY_OF, PACKAGE_A, comment=None),
            relationship_fixture(PACKAGE_C, Spdx2_RelationshipType.DEV_DEPENDENCY_OF, PACKAGE_A, comment="dev"),
        ]
    )
    payload = bump_spdx_document(document)

    assert payload.dependency_targets(_full_id(PACKAGE_A), scope=None) == [
        _full_id(PACKAGE_B),
        _full_id(PACKAGE_C),
    ]
    assert payload.dependency_targets(_full_id(PACKAGE_A), scope=LifecycleScopeType.RUNTIME) == [_full_id(PACKAGE_B)]
    assert payload.dependency_targets(_full_id(PACKAGE_A), scope=LifecycleScopeType.DEVELOPMENT) == [
        _full_id(PACKAGE_C)
    ]
    assert payload.dependency_targets(_full_id(PACKAGE_B), scope=None) == []

    # the query is consistent with the elements in the payload and with the written json-ld @graph
    file_name = str(tmp_path / "spdx3_document")
    write_payload(payload, file_name)
    with open(file_name + ".jsonld", encoding="utf-8") as file:
        graph = json.load(file)["@graph"]

    graph_dependencies = [
        element
        for element in graph
        if element.get("@type") == "SoftwareDependencyRelationship" and element.get("relationshipType") == "dependsOn"
    ]
    assert len(graph_dependencies) == 3
    for graph_dependency in graph_dependencies:
        from_id = graph_dependency["from"]
        scope = LifecycleScopeType[graph_dependency["scope"].upper()] if "scope" in graph_dependency else None
        # the graph element is the same object that the payload returns for its id
        payload_element = payload.get_element(graph_dependency["@id"])
        assert payload_element.from_element == from_id
        assert payload_element.scope == scope
        # and the query returns exactly the targets of all graph elements with this origin and scope
        expected_targets = sorted(
            {
                target
                for element in graph_dependencies
                if element["from"] == from_id
                and (LifecycleScopeType[element["scope"].upper()] if "scope" in element else None) == scope
                for target in element["to"]
            }
        )
        assert payload.dependency_targets(from_id, scope=scope) == expected_targets
