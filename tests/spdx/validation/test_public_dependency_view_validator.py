# SPDX-FileCopyrightText: 2026 spdx contributors
#
# SPDX-License-Identifier: Apache-2.0
"""Tests for document_validator.validate_public_dependency_view."""
import copy
import os
from datetime import datetime
from typing import List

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
from spdx_tools.spdx.validation.document_validator import validate_public_dependency_view
from spdx_tools.spdx.validation.validation_message import ValidationMessage
from spdx_tools.spdx.writer.write_anything import write_file

FIXTURE_FILE = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "data", "PublicDependencyGraph-v2.3.spdx.json")
)
PUBLIC_IDS = [
    "SPDXRef-PublicAlpha",
    "SPDXRef-PublicBeta",
    "SPDXRef-PublicGamma",
    "SPDXRef-PublicDelta",
]
DOCUMENT_ID = "SPDXRef-DOCUMENT"


@pytest.fixture(scope="module")
def fixture_source() -> Document:
    return parse_file(FIXTURE_FILE)


@pytest.fixture()
def fixture_view(fixture_source: Document) -> Document:
    return fixture_source.public_dependency_view(PUBLIC_IDS)


def test_valid_generated_view_returns_empty_list(fixture_source: Document, fixture_view: Document):
    messages = validate_public_dependency_view(fixture_source, fixture_view, PUBLIC_IDS)
    assert messages == []


def test_messages_are_validation_messages(fixture_source: Document, fixture_view: Document):
    messages = validate_public_dependency_view(fixture_source, fixture_view, PUBLIC_IDS)
    assert isinstance(messages, list)
    assert all(isinstance(message, ValidationMessage) for message in messages)


def test_round_trip_through_json_file_still_passes_review(fixture_source: Document, fixture_view: Document, tmp_path):
    output_file = tmp_path / "PublicDependencyView.spdx.json"
    # write_file validates the view before serialization and raises ValueError if it is invalid
    write_file(fixture_view, str(output_file))
    assert output_file.exists()

    reparsed_view = parse_file(str(output_file))
    messages = validate_public_dependency_view(fixture_source, reparsed_view, PUBLIC_IDS)
    assert messages == []


def test_round_trip_of_fixture_view_with_default_write_path(fixture_source: Document, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    view = fixture_source.public_dependency_view(PUBLIC_IDS)
    write_file(view, "public_dependency_view.spdx.json")
    reparsed = parse_file("public_dependency_view.spdx.json")
    assert validate_public_dependency_view(fixture_source, reparsed, PUBLIC_IDS) == []


# ---------------------------------------------------------------------------
# Input rule errors are raised as ValueError, same as Document.public_dependency_view
# ---------------------------------------------------------------------------


def test_validator_raises_for_non_23_source_version(fixture_source: Document):
    wrong_creation_info = copy.deepcopy(fixture_source.creation_info)
    wrong_creation_info.spdx_version = "SPDX-2.2"
    source_22 = Document(
        creation_info=wrong_creation_info,
        packages=fixture_source.packages,
        relationships=fixture_source.relationships,
    )
    # build a view from the 2.3 source; the validator must reject the 2.2 source first
    valid_view = fixture_source.public_dependency_view(PUBLIC_IDS)
    with pytest.raises(ValueError, match="SPDX 2.3"):
        validate_public_dependency_view(source_22, valid_view, PUBLIC_IDS)


@pytest.mark.parametrize(
    "bad_public_ids",
    [
        [],
        ["SPDXRef-PublicAlpha", "SPDXRef-PublicAlpha"],
        ["SPDXRef-Unknown"],
        ["SPDXRef-PublicAlpha", 42],
        ("SPDXRef-PublicAlpha",),
        "SPDXRef-PublicAlpha",
    ],
)
def test_validator_raises_for_invalid_public_ids(fixture_source: Document, fixture_view: Document, bad_public_ids):
    with pytest.raises(ValueError):
        validate_public_dependency_view(fixture_source, fixture_view, bad_public_ids)


# ---------------------------------------------------------------------------
# A view that violates any rule (or fails full-document validation) yields messages
# ---------------------------------------------------------------------------


def _mutated_copy(view: Document, mutate) -> Document:
    mutated = copy.deepcopy(view)
    mutate(mutated)
    return mutated


def test_non_document_view_returns_messages(fixture_source: Document):
    messages = validate_public_dependency_view(fixture_source, object(), PUBLIC_IDS)
    assert len(messages) == 1
    assert "Document" in messages[0].validation_message


def test_view_failing_full_document_validation_is_reported(fixture_source: Document, fixture_view: Document):
    # a relationship pointing at an unknown id fails the whole-document validation
    broken = _mutated_copy(
        fixture_view,
        lambda view: view.relationships.append(
            Relationship("SPDXRef-PublicAlpha", RelationshipType.DEPENDS_ON, "SPDXRef-DoesNotExist")
        ),
    )
    messages = validate_public_dependency_view(fixture_source, broken, PUBLIC_IDS)
    assert messages != []


def test_missing_describes_relationship_is_reported(fixture_source: Document, fixture_view: Document):
    broken = _mutated_copy(
        fixture_view,
        lambda view: setattr(
            view,
            "relationships",
            [
                r
                for r in view.relationships
                if not (
                    r.relationship_type is RelationshipType.DESCRIBES
                    and r.related_spdx_element_id == "SPDXRef-PublicDelta"
                )
            ],
        ),
    )
    messages = validate_public_dependency_view(fixture_source, broken, PUBLIC_IDS)
    assert any("DESCRIBE every selected public package" in m.validation_message for m in messages)


def test_relationship_comment_is_reported(fixture_source: Document, fixture_view: Document):
    def add_comment(view: Document):
        view.relationships[0] = Relationship(
            view.relationships[0].spdx_element_id,
            view.relationships[0].relationship_type,
            view.relationships[0].related_spdx_element_id,
            comment="a remark that must not be there",
        )

    broken = _mutated_copy(fixture_view, add_comment)
    messages = validate_public_dependency_view(fixture_source, broken, PUBLIC_IDS)
    assert any("must not carry a comment" in m.validation_message for m in messages)


def test_forbidden_relationship_type_is_reported(fixture_source: Document, fixture_view: Document):
    broken = _mutated_copy(
        fixture_view,
        lambda view: view.relationships.append(
            Relationship("SPDXRef-PublicAlpha", RelationshipType.CONTAINS, "SPDXRef-Transit-1")
        ),
    )
    messages = validate_public_dependency_view(fixture_source, broken, PUBLIC_IDS)
    assert any("only contain package-to-package DEPENDS_ON" in m.validation_message for m in messages)


def test_duplicate_dependency_edge_is_reported(fixture_source: Document, fixture_view: Document):
    edge = next(r for r in fixture_view.relationships if r.relationship_type is RelationshipType.DEPENDS_ON)

    def add_duplicate(view: Document):
        view.relationships.append(
            Relationship(edge.spdx_element_id, RelationshipType.DEPENDS_ON, edge.related_spdx_element_id)
        )

    broken = _mutated_copy(fixture_view, add_duplicate)
    messages = validate_public_dependency_view(fixture_source, broken, PUBLIC_IDS)
    assert any("appears more than once" in m.validation_message for m in messages)


def test_preserved_direct_public_edge_removal_is_reported(fixture_source: Document, fixture_view: Document):
    broken = _mutated_copy(
        fixture_view,
        lambda view: setattr(
            view,
            "relationships",
            [
                r
                for r in view.relationships
                if not (
                    r.relationship_type is RelationshipType.DEPENDS_ON
                    and r.spdx_element_id == "SPDXRef-PublicAlpha"
                    and r.related_spdx_element_id == "SPDXRef-PublicBeta"
                )
            ],
        ),
    )
    messages = validate_public_dependency_view(fixture_source, broken, PUBLIC_IDS)
    assert any("original direct DEPENDS_ON edge" in m.validation_message for m in messages)


def test_reachability_break_is_reported_on_pure_internal_path():
    source, public_ids = _small_chain_source()
    view = source.public_dependency_view(public_ids)
    assert validate_public_dependency_view(source, view, public_ids) == []

    broken = _mutated_copy(
        view,
        lambda v: setattr(
            v,
            "relationships",
            [
                r
                for r in v.relationships
                if not (
                    r.relationship_type is RelationshipType.DEPENDS_ON and r.related_spdx_element_id == "SPDXRef-B"
                )
            ],
        ),
    )
    messages = validate_public_dependency_view(source, broken, public_ids)
    assert any("dependency reachability" in m.validation_message for m in messages)


def test_wrong_public_package_name_is_reported(fixture_source: Document, fixture_view: Document):
    def rename(view: Document):
        public_package = next(p for p in view.packages if p.spdx_id == "SPDXRef-PublicAlpha")
        public_package.name = "someone-else"

    broken = _mutated_copy(fixture_view, rename)
    messages = validate_public_dependency_view(fixture_source, broken, PUBLIC_IDS)
    assert any("must keep the name of the source package" in m.validation_message for m in messages)


def test_package_with_extra_fields_or_wrong_analysis_flag_is_reported(
    fixture_source: Document, fixture_view: Document
):
    def enrich(view: Document):
        public_package = next(p for p in view.packages if p.spdx_id == "SPDXRef-PublicAlpha")
        public_package.version = "9.9.9"
        public_package.files_analyzed = True

    broken = _mutated_copy(fixture_view, enrich)
    messages = validate_public_dependency_view(fixture_source, broken, PUBLIC_IDS)
    assert any("files_analyzed=False" in m.validation_message for m in messages)
    assert any("field version" in m.validation_message for m in messages)


def test_leaked_internal_package_id_is_reported(fixture_source: Document, fixture_view: Document):
    def leak(view: Document):
        view.packages.append(
            Package(
                spdx_id="SPDXRef-InternalCore",
                name="internal-core",
                download_location=SpdxNoAssertion(),
                files_analyzed=False,
            )
        )

    broken = _mutated_copy(fixture_view, leak)
    messages = validate_public_dependency_view(fixture_source, broken, PUBLIC_IDS)
    assert any("SPDXRef-InternalCore" in m.validation_message for m in messages)


def test_bad_transit_id_pattern_and_name_are_reported(fixture_source: Document, fixture_view: Document):
    def add_bad_transit(view: Document):
        view.packages.append(
            Package(
                spdx_id="SPDXRef-Transit-0",
                name="not-transit",
                download_location=SpdxNoAssertion(),
                files_analyzed=False,
            )
        )

    broken = _mutated_copy(fixture_view, add_bad_transit)
    messages = validate_public_dependency_view(fixture_source, broken, PUBLIC_IDS)
    assert messages != []


def test_non_empty_other_collection_is_reported(fixture_source: Document, fixture_view: Document):
    from spdx_tools.spdx.model import File, FileType

    def add_file(view: Document):
        view.files.append(
            File(
                name="./x.py",
                spdx_id="SPDXRef-ViewFile",
                checksums=[],
                file_types=[FileType.SOURCE],
            )
        )

    broken = _mutated_copy(fixture_view, add_file)
    messages = validate_public_dependency_view(fixture_source, broken, PUBLIC_IDS)
    assert any("must not contain any files" in m.validation_message for m in messages)


def test_cleared_creation_info_fields_are_checked(fixture_source: Document, fixture_view: Document):
    def restore_comment(view: Document):
        view.creation_info.creator_comment = "leftover comment"

    broken = _mutated_copy(fixture_view, restore_comment)
    messages = validate_public_dependency_view(fixture_source, broken, PUBLIC_IDS)
    assert any("creator_comment must be cleared" in m.validation_message for m in messages)


# ---------------------------------------------------------------------------
# The validator accepts conforming views that use direct edges or compressed
# transit packages instead of the builder's one-transit-per-internal encoding.
# ---------------------------------------------------------------------------


def test_validator_accepts_direct_edge_only_view():
    source, public_ids = _small_chain_source(with_direct_edge=True)
    creation_info = _clean_creation_info(source.creation_info)
    view = Document(
        creation_info=creation_info,
        packages=[
            Package(spdx_id="SPDXRef-A", name="a", download_location=SpdxNoAssertion(), files_analyzed=False),
            Package(spdx_id="SPDXRef-B", name="b", download_location=SpdxNoAssertion(), files_analyzed=False),
        ],
        relationships=[
            Relationship(DOCUMENT_ID, RelationshipType.DESCRIBES, "SPDXRef-A"),
            Relationship(DOCUMENT_ID, RelationshipType.DESCRIBES, "SPDXRef-B"),
            Relationship("SPDXRef-A", RelationshipType.DEPENDS_ON, "SPDXRef-B"),
        ],
    )
    assert validate_public_dependency_view(source, view, public_ids) == []


def test_validator_accepts_compressed_transit_view_with_direct_edge():
    source, public_ids = _small_chain_source(with_direct_edge=True)
    creation_info = _clean_creation_info(source.creation_info)
    view = Document(
        creation_info=creation_info,
        packages=[
            Package(spdx_id="SPDXRef-A", name="a", download_location=SpdxNoAssertion(), files_analyzed=False),
            Package(spdx_id="SPDXRef-B", name="b", download_location=SpdxNoAssertion(), files_analyzed=False),
            Package(
                spdx_id="SPDXRef-Transit-42",
                name="transit",
                download_location=SpdxNoAssertion(),
                files_analyzed=False,
            ),
        ],
        relationships=[
            Relationship(DOCUMENT_ID, RelationshipType.DESCRIBES, "SPDXRef-A"),
            Relationship(DOCUMENT_ID, RelationshipType.DESCRIBES, "SPDXRef-B"),
            Relationship("SPDXRef-A", RelationshipType.DEPENDS_ON, "SPDXRef-B"),
            Relationship("SPDXRef-A", RelationshipType.DEPENDS_ON, "SPDXRef-Transit-42"),
            Relationship("SPDXRef-Transit-42", RelationshipType.DEPENDS_ON, "SPDXRef-B"),
        ],
    )
    assert validate_public_dependency_view(source, view, public_ids) == []


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _clean_creation_info(source_creation_info: CreationInfo) -> CreationInfo:
    creation_info = copy.deepcopy(source_creation_info)
    creation_info.creator_comment = None
    creation_info.document_comment = None
    creation_info.external_document_refs = []
    return creation_info


def _small_chain_source(with_direct_edge: bool = False) -> tuple[Document, List[str]]:
    creation_info = CreationInfo(
        spdx_version="SPDX-2.3",
        spdx_id=DOCUMENT_ID,
        name="small chain",
        document_namespace="https://example.com/small-chain",
        creators=[Actor(ActorType.PERSON, "Tester")],
        created=datetime(2026, 1, 1),
        creator_comment="cc",
        document_comment="dc",
    )
    packages = [
        Package(spdx_id="SPDXRef-A", name="a", download_location="https://example.com/a", files_analyzed=True),
        Package(spdx_id="SPDXRef-B", name="b", download_location="https://example.com/b", files_analyzed=True),
        Package(spdx_id="SPDXRef-I", name="internal", download_location="https://example.com/i", files_analyzed=True),
    ]
    relationships = [
        Relationship(DOCUMENT_ID, RelationshipType.DESCRIBES, "SPDXRef-A"),
        Relationship(DOCUMENT_ID, RelationshipType.DESCRIBES, "SPDXRef-B"),
        Relationship(DOCUMENT_ID, RelationshipType.DESCRIBES, "SPDXRef-I"),
        Relationship("SPDXRef-A", RelationshipType.DEPENDS_ON, "SPDXRef-I"),
        Relationship("SPDXRef-I", RelationshipType.DEPENDS_ON, "SPDXRef-B"),
    ]
    if with_direct_edge:
        relationships.append(Relationship("SPDXRef-A", RelationshipType.DEPENDS_ON, "SPDXRef-B"))
    return Document(creation_info=creation_info, packages=packages, relationships=relationships), [
        "SPDXRef-A",
        "SPDXRef-B",
    ]
