# SPDX-FileCopyrightText: 2026 spdx contributors
#
# SPDX-License-Identifier: Apache-2.0
"""
Public dependency views of an SPDX 2.3 document.

A public dependency view hides the records of internal packages while preserving the dependency paths
between the packages that are shared with a cooperation partner (the "public" packages). The source
dependency graph only contains ``DEPENDS_ON`` relationships whose two endpoints are packages of the
source document; edges are directed from ``spdx_element_id`` to ``related_spdx_element_id``.

Paths that cross internal packages are represented in the view by anonymous ``transit`` packages with
IDs ``SPDXRef-Transit-<positive integer>`` (one transit package per internal package that takes part in
the dependency graph). Paths may alternatively be represented by direct edges, which is why the
validation of a view is based on reachability between the public packages and on the structural rules
below rather than on a specific compression of internal paths.
"""
from __future__ import annotations

import itertools
import re
from copy import deepcopy
from typing import TYPE_CHECKING, Dict, List, Set, Tuple

from spdx_tools.spdx.datetime_conversions import datetime_to_iso_string
from spdx_tools.spdx.model.package import Package
from spdx_tools.spdx.model.relationship import Relationship, RelationshipType
from spdx_tools.spdx.model.spdx_no_assertion import SpdxNoAssertion
from spdx_tools.spdx.validation.validation_message import SpdxElementType, ValidationContext, ValidationMessage

if TYPE_CHECKING:
    from spdx_tools.spdx.model.document import Document

SPDX_2_3 = "SPDX-2.3"
TRANSIT_PACKAGE_NAME = "transit"
TRANSIT_ID_PREFIX = "SPDXRef-Transit-"
TRANSIT_ID_PATTERN = re.compile(r"^" + re.escape(TRANSIT_ID_PREFIX) + r"[1-9][0-9]*$")
NO_ASSERTION_STRING = "NOASSERTION"

# Package fields other than spdx_id, name, files_analyzed and download_location must keep their
# model defaults in an output package.
_OUTPUT_PACKAGE_DEFAULT_VALUES: Dict[str, object] = {
    "version": None,
    "file_name": None,
    "supplier": None,
    "originator": None,
    "verification_code": None,
    "checksums": [],
    "homepage": None,
    "source_info": None,
    "license_concluded": None,
    "license_info_from_files": [],
    "license_declared": None,
    "license_comment": None,
    "copyright_text": None,
    "summary": None,
    "description": None,
    "comment": None,
    "external_references": [],
    "attribution_texts": [],
    "primary_package_purpose": None,
    "release_date": None,
    "built_date": None,
    "valid_until_date": None,
}


def validate_public_ids(source: "Document", public_ids: object) -> List[str]:
    """
    Validate the source SPDX version and the ``public_ids`` list.

    Raises ``ValueError`` if the source version is not SPDX-2.3 or if ``public_ids`` is not a non-empty,
    duplicate-free list whose entries are SPDX IDs of packages contained in ``source``. The validated
    list is returned unchanged (as a new list).
    """
    creation_info = source.creation_info
    if creation_info.spdx_version != SPDX_2_3:
        raise ValueError(
            "a public dependency view can only be derived from an SPDX 2.3 document, but the source "
            f"document's spdx_version is {creation_info.spdx_version!r}"
        )

    if not isinstance(public_ids, list):
        raise ValueError(
            "public_ids must be a non-empty, duplicate-free list of SPDX IDs of packages contained "
            "in the source document"
        )
    if len(public_ids) == 0:
        raise ValueError(
            "public_ids must be a non-empty list of SPDX IDs of packages contained in the source document"
        )

    source_package_ids = {package.spdx_id for package in source.packages}
    seen: Set[str] = set()
    for public_id in public_ids:
        if not isinstance(public_id, str) or public_id not in source_package_ids:
            raise ValueError(
                "every entry of public_ids must be the SPDX ID of a package in the source document, "
                f"but found: {public_id!r}"
            )
        if public_id in seen:
            raise ValueError(
                f"public_ids must not contain duplicate SPDX IDs, but {public_id!r} occurs more than once"
            )
        seen.add(public_id)

    return list(public_ids)


def extract_package_dependency_graph(document: "Document") -> Tuple[Dict[str, Set[str]], Set[str]]:
    """
    Extract the package dependency graph of a document.

    Only ``DEPENDS_ON`` relationships with both endpoints being package IDs of the document are
    considered. The returned adjacency mapping points from ``spdx_element_id`` to the set of
    ``related_spdx_element_id`` values; duplicate relationships are collapsed and relationship order
    has no effect. The second return value is the set of all package IDs of the document.
    """
    package_ids = {package.spdx_id for package in document.packages}
    adjacency: Dict[str, Set[str]] = {package_id: set() for package_id in package_ids}

    for relationship in document.relationships:
        if relationship.relationship_type is not RelationshipType.DEPENDS_ON:
            continue
        origin = relationship.spdx_element_id
        target = relationship.related_spdx_element_id
        if not isinstance(origin, str) or not isinstance(target, str):
            continue
        if origin in package_ids and target in package_ids:
            adjacency[origin].add(target)
            adjacency.setdefault(target, set())

    return adjacency, package_ids


def dependency_reaches(adjacency: Dict[str, Set[str]], start: str, target: str) -> bool:
    """Return whether there is a directed dependency path from ``start`` to ``target`` (cycles safe)."""
    if start == target:
        return True

    visited: Set[str] = {start}
    stack: List[str] = [start]
    while stack:
        current = stack.pop()
        for neighbor in adjacency.get(current, set()):
            if neighbor == target:
                return True
            if neighbor not in visited:
                visited.add(neighbor)
                stack.append(neighbor)
    return False


def build_public_dependency_view(source: "Document", public_ids: List[str]) -> "Document":
    """
    Build an independent public dependency view of ``source`` for the packages listed in ``public_ids``.

    See the module docstring and ``Document.public_dependency_view`` for the exact contract. Raises
    ``ValueError`` for invalid source versions or ``public_ids`` (see :func:`validate_public_ids`).
    """
    ordered_public_ids = validate_public_ids(source, public_ids)
    public_id_set = set(ordered_public_ids)
    source_packages_by_id = {package.spdx_id: package for package in source.packages}
    adjacency, source_package_ids = extract_package_dependency_graph(source)

    # Every internal package that is an endpoint of a qualifying dependency edge is represented by a
    # transit package; isolated internal packages carry no dependency information and are hidden.
    active_internal_ids: Set[str] = set()
    for origin, targets in adjacency.items():
        for target in targets:
            for endpoint in (origin, target):
                if endpoint not in public_id_set:
                    active_internal_ids.add(endpoint)

    # Deterministic numbering following the order of packages in the source document (relationship
    # order has no effect); the generated IDs must never collide with a source package ID or with
    # each other.
    ordered_active_internal_ids = [
        package.spdx_id for package in source.packages if package.spdx_id in active_internal_ids
    ]
    transit_id_by_internal: Dict[str, str] = {}
    reserved_ids: Set[str] = set(source_package_ids)
    next_transit_number = 1
    for internal_id in ordered_active_internal_ids:
        while True:
            transit_id = f"{TRANSIT_ID_PREFIX}{next_transit_number}"
            next_transit_number += 1
            if transit_id not in reserved_ids:
                break
        reserved_ids.add(transit_id)
        transit_id_by_internal[internal_id] = transit_id

    view_packages: List[Package] = []
    for public_id in ordered_public_ids:
        view_packages.append(
            Package(
                spdx_id=public_id,
                name=source_packages_by_id[public_id].name,
                download_location=SpdxNoAssertion(),
                files_analyzed=False,
            )
        )
    for internal_id in ordered_active_internal_ids:
        view_packages.append(
            Package(
                spdx_id=transit_id_by_internal[internal_id],
                name=TRANSIT_PACKAGE_NAME,
                download_location=SpdxNoAssertion(),
                files_analyzed=False,
            )
        )

    def to_view_id(source_id: str) -> str:
        if source_id in public_id_set:
            return source_id
        return transit_id_by_internal[source_id]

    # Collapse duplicate edges; sets make the result independent of relationship order.
    dependency_edges: Set[Tuple[str, str]] = set()
    for origin, targets in adjacency.items():
        for target in targets:
            dependency_edges.add((to_view_id(origin), to_view_id(target)))
    sorted_dependency_edges = sorted(dependency_edges)

    # Inherit the creation information as an independent copy and clear the fields that must not be
    # carried into the view.
    view_creation_info = deepcopy(source.creation_info)
    view_creation_info.external_document_refs = []
    view_creation_info.creator_comment = None
    view_creation_info.document_comment = None

    document_id = source.creation_info.spdx_id
    view_relationships: List[Relationship] = [
        Relationship(document_id, RelationshipType.DESCRIBES, public_id) for public_id in ordered_public_ids
    ]
    view_relationships.extend(
        Relationship(origin, RelationshipType.DEPENDS_ON, target) for origin, target in sorted_dependency_edges
    )

    # Imported here to avoid an import cycle between the model package and this module.
    from spdx_tools.spdx.model import Document

    return Document(
        creation_info=view_creation_info,
        packages=view_packages,
        relationships=view_relationships,
    )


def check_public_dependency_view_rules(
    source: "Document", view: "Document", public_ids: List[str]
) -> List[ValidationMessage]:
    """
    Check the structural and semantic rules of a public dependency view against ``source``.

    The input rules for the source version and ``public_ids`` must already have been validated (they
    raise ``ValueError`` on violation); this function only reports view violations as
    :class:`ValidationMessage` instances. The full-document validation of ``view`` is performed by the
    caller, :func:`spdx_tools.spdx.validation.document_validator.validate_public_dependency_view`.
    """
    messages: List[ValidationMessage] = []
    source_creation_info = source.creation_info
    view_creation_info = view.creation_info
    document_context = ValidationContext(spdx_id=view_creation_info.spdx_id, element_type=SpdxElementType.DOCUMENT)

    ordered_public_ids = list(public_ids)
    public_id_set = set(ordered_public_ids)
    source_packages_by_id = {package.spdx_id: package for package in source.packages}
    source_package_ids = set(source_packages_by_id)
    view_package_ids = {package.spdx_id for package in view.packages}

    messages.extend(_check_creation_info(source_creation_info, view_creation_info, document_context))
    messages.extend(_check_empty_collections(view, document_context))
    _check_packages(source_packages_by_id, source_package_ids, public_id_set, view, messages)
    dependency_edges = _check_relationships(
        view_creation_info.spdx_id, public_id_set, view_package_ids, view, messages
    )
    messages.extend(
        _check_reachability_and_direct_edges(source, view, ordered_public_ids, public_id_set, dependency_edges)
    )

    return messages


def _is_no_assertion(value: object) -> bool:
    return isinstance(value, SpdxNoAssertion) or value == NO_ASSERTION_STRING


def _check_creation_info(
    source_creation_info, view_creation_info, context: ValidationContext
) -> List[ValidationMessage]:
    messages: List[ValidationMessage] = []

    def add(detail: str) -> None:
        messages.append(
            ValidationMessage(
                f"the public dependency view must inherit the source document's creation information, but {detail}",
                context,
            )
        )

    if view_creation_info.spdx_version != SPDX_2_3:
        add(f"the spdx_version is {view_creation_info.spdx_version!r}, expected {SPDX_2_3!r}")

    for field_name in ["spdx_id", "name", "document_namespace", "data_license"]:
        source_value = getattr(source_creation_info, field_name)
        view_value = getattr(view_creation_info, field_name)
        if view_value != source_value:
            add(f"{field_name} differs from the source document: view={view_value!r}, source={source_value!r}")

    if view_creation_info.creators != source_creation_info.creators:
        add("the creators differ from the source document's creators")

    # Compare the normalized ISO representation so that a write/read round-trip (which truncates
    # microseconds and normalizes the timezone) is still accepted.
    if datetime_to_iso_string(view_creation_info.created) != datetime_to_iso_string(source_creation_info.created):
        add(
            f"the created timestamp differs from the source document: view={view_creation_info.created!r}, "
            f"source={source_creation_info.created!r}"
        )

    if view_creation_info.license_list_version != source_creation_info.license_list_version:
        add("the license_list_version differs from the source document")

    if view_creation_info.creator_comment is not None:
        add("creator_comment must be cleared (None)")
    if view_creation_info.document_comment is not None:
        add("document_comment must be cleared (None)")
    if view_creation_info.external_document_refs != []:
        add("the external document references must be cleared (an empty list)")

    return messages


def _check_empty_collections(view: "Document", context: ValidationContext) -> List[ValidationMessage]:
    messages: List[ValidationMessage] = []
    for attribute, label in [
        ("files", "files"),
        ("snippets", "snippets"),
        ("annotations", "annotations"),
        ("extracted_licensing_info", "extracted licensing information"),
    ]:
        collection = getattr(view, attribute)
        if collection:
            messages.append(
                ValidationMessage(
                    f"the public dependency view must not contain any {label}, but found {len(collection)}",
                    context,
                )
            )
    return messages


def _check_minimal_output_package(package: Package, context: ValidationContext) -> List[ValidationMessage]:
    messages: List[ValidationMessage] = []
    package_id = package.spdx_id

    if package.files_analyzed is not False:
        messages.append(
            ValidationMessage(
                f"output package {package_id!r} must have files_analyzed=False, but it is {package.files_analyzed!r}",
                context,
            )
        )

    if not _is_no_assertion(package.download_location):
        messages.append(
            ValidationMessage(
                f"output package {package_id!r} must have download_location=NOASSERTION, but it is "
                f"{package.download_location!r}",
                context,
            )
        )

    for field_name, expected_default in _OUTPUT_PACKAGE_DEFAULT_VALUES.items():
        value = getattr(package, field_name)
        if value != expected_default:
            messages.append(
                ValidationMessage(
                    f"output package {package_id!r} must only set spdx_id, name, files_analyzed and "
                    f"download_location; field {field_name} must be its default {expected_default!r}, but is "
                    f"{value!r}",
                    context,
                )
            )

    return messages


def _check_packages(
    source_packages_by_id: Dict[str, Package],
    source_package_ids: Set[str],
    public_id_set: Set[str],
    view: "Document",
    messages: List[ValidationMessage],
) -> None:
    for package in view.packages:
        package_id = package.spdx_id
        context = ValidationContext(spdx_id=package_id, element_type=SpdxElementType.PACKAGE, full_element=package)

        if package_id in public_id_set:
            source_package = source_packages_by_id[package_id]
            if package.name != source_package.name:
                messages.append(
                    ValidationMessage(
                        f"the public package {package_id!r} must keep the name of the source package "
                        f"{source_package.name!r}, but the view names it {package.name!r}",
                        context,
                    )
                )
            messages.extend(_check_minimal_output_package(package, context))
        elif TRANSIT_ID_PATTERN.match(package_id) is not None and package_id not in source_package_ids:
            if package.name != TRANSIT_PACKAGE_NAME:
                messages.append(
                    ValidationMessage(
                        f"the transit package {package_id!r} must be named {TRANSIT_PACKAGE_NAME!r}, "
                        f"but its name is {package.name!r}",
                        context,
                    )
                )
            messages.extend(_check_minimal_output_package(package, context))
        else:
            messages.append(
                ValidationMessage(
                    f"package {package_id!r} is neither one of the selected public packages nor a transit "
                    f"package with an ID of the form {TRANSIT_ID_PREFIX}<positive integer> that does not collide "
                    "with a source package ID; the view may only contain the selected public packages and transit "
                    "packages",
                    context,
                )
            )


def _check_relationships(
    document_id: str,
    public_id_set: Set[str],
    view_package_ids: Set[str],
    view: "Document",
    messages: List[ValidationMessage],
) -> Set[Tuple[str, str]]:
    dependency_edges: Set[Tuple[str, str]] = set()
    seen_dependency_edges: Set[Tuple[str, str]] = set()
    describes_counts: Dict[str, int] = {public_id: 0 for public_id in public_id_set}

    for relationship in view.relationships:
        context = ValidationContext(element_type=SpdxElementType.RELATIONSHIP, full_element=relationship)

        if relationship.comment is not None:
            messages.append(
                ValidationMessage("relationships in the public dependency view must not carry a comment", context)
            )

        relationship_type = relationship.relationship_type
        origin = relationship.spdx_element_id
        target = relationship.related_spdx_element_id

        if relationship_type is RelationshipType.DESCRIBES:
            if origin != document_id or not isinstance(target, str) or target not in public_id_set:
                messages.append(
                    ValidationMessage(
                        "the only DESCRIBES relationships allowed in the view are "
                        f"{document_id} DESCRIBES <selected public package ID>; found "
                        f"{origin!r} DESCRIBES {target!r}",
                        context,
                    )
                )
            else:
                describes_counts[target] += 1

        elif relationship_type is RelationshipType.DEPENDS_ON:
            if not isinstance(origin, str) or not isinstance(target, str):
                messages.append(
                    ValidationMessage(
                        f"a DEPENDS_ON relationship in the view must connect two package IDs, but found "
                        f"{origin!r} -> {target!r}",
                        context,
                    )
                )
                continue
            if origin not in view_package_ids or target not in view_package_ids:
                messages.append(
                    ValidationMessage(
                        f"a DEPENDS_ON relationship in the view must connect two packages contained in the "
                        f"view, but {origin!r} -> {target!r} references an unknown package",
                        context,
                    )
                )
                continue

            edge = (origin, target)
            if edge in seen_dependency_edges:
                messages.append(
                    ValidationMessage(
                        f"the DEPENDS_ON edge {origin} -> {target} appears more than once in the view; "
                        "duplicate edges must be reduced to a single edge",
                        context,
                    )
                )
            seen_dependency_edges.add(edge)
            dependency_edges.add(edge)

        else:
            messages.append(
                ValidationMessage(
                    "the public dependency view may only contain package-to-package DEPENDS_ON relationships "
                    f"and document-to-public-package DESCRIBES relationships, but found relationship type "
                    f"{relationship_type.name}",
                    context,
                )
            )

    for public_id, count in describes_counts.items():
        context = ValidationContext(spdx_id=public_id, element_type=SpdxElementType.DOCUMENT)
        if count == 0:
            messages.append(
                ValidationMessage(
                    f"the document must DESCRIBE every selected public package, but no DESCRIBES relationship "
                    f"targets {public_id!r}",
                    context,
                )
            )
        elif count > 1:
            messages.append(
                ValidationMessage(
                    f"the public package {public_id!r} is the target of {count} DESCRIBES relationships; "
                    "exactly one DESCRIBES relationship per public package is required",
                    context,
                )
            )

    return dependency_edges


def _check_reachability_and_direct_edges(
    source: "Document",
    view: "Document",
    ordered_public_ids: List[str],
    public_id_set: Set[str],
    dependency_edges: Set[Tuple[str, str]],
) -> List[ValidationMessage]:
    messages: List[ValidationMessage] = []
    source_adjacency, _ = extract_package_dependency_graph(source)
    view_adjacency, _ = extract_package_dependency_graph(view)

    # Original direct edges between two public packages must be retained verbatim, even when the
    # reachability could also be expressed through transit packages.
    source_direct_public_edges = {
        (origin, target)
        for origin, targets in source_adjacency.items()
        for target in targets
        if origin in public_id_set and target in public_id_set
    }
    for origin, target in sorted(source_direct_public_edges):
        if (origin, target) not in dependency_edges:
            messages.append(
                ValidationMessage(
                    f"the original direct DEPENDS_ON edge between the public packages {origin!r} and {target!r} "
                    "must be preserved in the view",
                    ValidationContext(
                        spdx_id=origin,
                        element_type=SpdxElementType.RELATIONSHIP,
                    ),
                )
            )

    # For every ordered pair of distinct public packages, reachability must be equivalent.
    for source_public_id, target_public_id in itertools.permutations(ordered_public_ids, 2):
        source_reaches = dependency_reaches(source_adjacency, source_public_id, target_public_id)
        view_reaches = dependency_reaches(view_adjacency, source_public_id, target_public_id)
        if source_reaches != view_reaches:
            messages.append(
                ValidationMessage(
                    f"the dependency reachability between the public packages {source_public_id!r} and "
                    f"{target_public_id!r} does not match the source document: the source graph reaches="
                    f"{source_reaches}, while the view graph reaches={view_reaches}",
                    ValidationContext(spdx_id=source_public_id, element_type=SpdxElementType.DOCUMENT),
                )
            )

    return messages
