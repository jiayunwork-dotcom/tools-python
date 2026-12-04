# SPDX-FileCopyrightText: 2022 spdx contributors
#
# SPDX-License-Identifier: Apache-2.0
import hashlib
import json
import threading

from beartype.typing import Any, Callable, Dict, List, Optional

from spdx_tools.spdx.model import ChecksumAlgorithm, Document, ExternalDocumentRef, RelationshipType
from spdx_tools.spdx.model.relationship_filters import filter_by_type_and_origin, filter_by_type_and_target
from spdx_tools.spdx.parser.json.json_parser import remove_json_control_chars_hook
from spdx_tools.spdx.parser.jsonlikedict.json_like_dict_parser import JsonLikeDictParser
from spdx_tools.spdx.public_dependency_view import check_public_dependency_view_rules, validate_public_ids
from spdx_tools.spdx.validation.annotation_validator import validate_annotations
from spdx_tools.spdx.validation.creation_info_validator import validate_creation_info
from spdx_tools.spdx.validation.extracted_licensing_info_validator import validate_extracted_licensing_infos
from spdx_tools.spdx.validation.file_validator import validate_files
from spdx_tools.spdx.validation.package_validator import validate_packages
from spdx_tools.spdx.validation.relationship_validator import validate_relationships
from spdx_tools.spdx.validation.snippet_validator import validate_snippets
from spdx_tools.spdx.validation.spdx_id_validators import (
    get_list_of_all_spdx_ids,
    is_valid_external_doc_ref_id,
    is_valid_internal_spdx_id,
)
from spdx_tools.spdx.validation.validation_message import SpdxElementType, ValidationContext, ValidationMessage


class ExternalDocumentCatalog:
    """
    A swappable source of external SPDX documents, used to validate the ExternalDocumentRefs of a document.

    The provided `load` callable is expected to return the referenced document as UTF-8 encoded JSON raw bytes
    for a declared document URI and to raise a KeyError if the URI is not known.

    The source can be swapped at any time via replace(). Swapping returns immediately, without waiting for
    load calls of the previous source that are still in flight. A validation run that started before the swap
    keeps using the previous source for the whole run, so a single validation never mixes data from two
    sources, while validation runs started after the swap use the new source.

    Usage:
        catalog = ExternalDocumentCatalog(load=lambda uri: json_bytes_by_uri[uri])
        validation_messages = validate_full_spdx_document(document, external_catalog=catalog)
        # when the supplier swaps their source:
        catalog.replace(load=lambda uri: new_json_bytes_by_uri[uri])
    """

    def __init__(self, load: Callable[[str], bytes]):
        self._lock = threading.Lock()
        self._load = load

    def replace(self, load: Callable[[str], bytes]) -> None:
        """
        Swap the whole source of external documents. Returns None and does not wait for load calls of the
        previous source that are still in flight.
        """
        with self._lock:
            self._load = load

    def _snapshot(self) -> Callable[[str], bytes]:
        """Return the load callable that is current at this point in time."""
        with self._lock:
            return self._load


class _CatalogSnapshot:
    """
    A consistent view of an ExternalDocumentCatalog for a single validation run.

    All documents are retrieved through the load callable that was current when the validation run started,
    so a validation never mixes documents from an old and a new source even if the catalog is swapped
    mid-validation. Each URI is loaded at most once per validation run; the next validation run fetches
    the data again.
    """

    def __init__(self, catalog: ExternalDocumentCatalog):
        self._load = catalog._snapshot()
        self._loaded: Dict[str, Any] = {}

    def load(self, uri: str) -> bytes:
        if uri not in self._loaded:
            try:
                self._loaded[uri] = self._load(uri)
            except Exception as exc:  # the failure is reported as a validation message by the caller
                self._loaded[uri] = exc
        loaded = self._loaded[uri]
        if isinstance(loaded, Exception):
            raise loaded
        return loaded


def validate_full_spdx_document(
    document: Document, spdx_version: str | None = None, external_catalog: ExternalDocumentCatalog | None = None
) -> List[ValidationMessage]:
    """
    Validates the whole document and returns a list of ValidationMessages (empty if the document is valid).

    If an ExternalDocumentCatalog is provided, the external document references of the document are
    additionally verified against the documents retrieved from the catalog: the declared SHA256 checksums
    must match the retrieved raw bytes, the documentNamespace of a retrieved document must equal the
    declared URI, the retrieved documents must be valid themselves and every "DocumentRef-X:SPDXRef-Y"
    used in the document's relationships must resolve to an SPDXRef-Y contained in the document referenced
    by DocumentRef-X. Only directly referenced documents are checked. Each URI is loaded at most once per
    validation run.
    """
    validation_messages: List[ValidationMessage] = []

    # SPDX version validation has to happen here because subsequent validators rely on it
    document_version: str = document.creation_info.spdx_version
    context = ValidationContext(spdx_id=document.creation_info.spdx_id, element_type=SpdxElementType.DOCUMENT)
    if not spdx_version:
        spdx_version = document_version

    if document_version not in ["SPDX-2.2", "SPDX-2.3"]:
        validation_messages.append(
            ValidationMessage(
                f'only SPDX versions "SPDX-2.2" and "SPDX-2.3" are supported, but the document\'s spdx_version is: '
                f"{document_version}",
                context,
            )
        )
    elif spdx_version != document_version:
        validation_messages.append(
            ValidationMessage(
                f"provided SPDX version {spdx_version} does not match "
                f"the document's SPDX version {document_version}",
                context,
            )
        )

    if validation_messages:
        validation_messages.append(
            ValidationMessage(
                "There are issues concerning the SPDX version of the document. "
                "As subsequent validation relies on the correct version, "
                "the validation process has been cancelled.",
                context,
            )
        )
        return validation_messages

    validation_messages.extend(validate_creation_info(document.creation_info, spdx_version))
    validation_messages.extend(validate_packages(document.packages, spdx_version, document))
    validation_messages.extend(validate_files(document.files, spdx_version, document))
    validation_messages.extend(validate_snippets(document.snippets, spdx_version, document))
    validation_messages.extend(validate_annotations(document.annotations, document))
    validation_messages.extend(validate_relationships(document.relationships, spdx_version, document))
    validation_messages.extend(validate_extracted_licensing_infos(document.extracted_licensing_info))

    document_id = document.creation_info.spdx_id
    document_describes_relationships = filter_by_type_and_origin(
        document.relationships, RelationshipType.DESCRIBES, document_id
    )
    described_by_document_relationships = filter_by_type_and_target(
        document.relationships, RelationshipType.DESCRIBED_BY, document_id
    )

    only_a_single_package = len(document.packages) == 1 and not document.files and not document.snippets
    if not only_a_single_package and not document_describes_relationships + described_by_document_relationships:
        validation_messages.append(
            ValidationMessage(
                f'there must be at least one relationship "{document_id} DESCRIBES ..." or "... DESCRIBED_BY '
                f'{document_id}" when there is not only a single package present',
                ValidationContext(spdx_id=document_id, element_type=SpdxElementType.DOCUMENT),
            )
        )

    all_spdx_ids: List[str] = get_list_of_all_spdx_ids(document)
    auxiliary_set = set()
    duplicated_spdx_ids = set(
        spdx_id for spdx_id in all_spdx_ids if spdx_id in auxiliary_set or auxiliary_set.add(spdx_id)
    )

    if duplicated_spdx_ids:
        validation_messages.append(
            ValidationMessage(
                f"every spdx_id must be unique within the document, but found the following duplicates: "
                f"{sorted(duplicated_spdx_ids)}",
                context,
            )
        )

    if external_catalog is not None:
        validation_messages.extend(_validate_external_documents(document, external_catalog))

    return validation_messages


def validate_public_dependency_view(
    source: Document, view: Document, public_ids: List[str]
) -> List[ValidationMessage]:
    """
    Validate a public dependency view produced (or otherwise constructed) from ``source`` for the
    public package IDs in ``public_ids``.

    The source version and the ``public_ids`` list obey the same input rules as
    :meth:`spdx_tools.spdx.model.document.Document.public_dependency_view` and violations raise
    ``ValueError``. The view itself is checked against the public-dependency-view rules (only the
    selected public packages and conforming ``transit`` packages, the inherited and cleared creation
    information, the restricted relationship set without comments, empty other collections, preserved
    direct public-to-public edges and equivalent public-to-public reachability) and additionally has
    to pass :func:`validate_full_spdx_document`. Returns a non-empty list of
    :class:`ValidationMessage` instances if the view violates any rule or is not a valid document,
    and an empty list otherwise.
    """
    # Input rule violations (source version and public_ids) are programming errors and raise,
    # matching Document.public_dependency_view.
    validate_public_ids(source, public_ids)

    if not isinstance(view, Document):
        return [
            ValidationMessage(
                f"the public dependency view must be a Document instance, but got {type(view).__name__}",
                ValidationContext(element_type=SpdxElementType.DOCUMENT),
            )
        ]

    validation_messages: List[ValidationMessage] = validate_full_spdx_document(view)
    validation_messages.extend(check_public_dependency_view_rules(source, view, public_ids))
    return validation_messages


def _validate_external_documents(
    document: Document, external_catalog: ExternalDocumentCatalog
) -> List[ValidationMessage]:
    """
    Validates the external document references of the document against the documents retrieved from the
    provided catalog. Only directly referenced documents are checked.
    """
    validation_messages: List[ValidationMessage] = []
    document_id = document.creation_info.spdx_id
    external_document_refs = document.creation_info.external_document_refs

    seen_ref_ids = set()
    duplicated_ref_ids = set()
    for external_document_ref in external_document_refs:
        if external_document_ref.document_ref_id in seen_ref_ids:
            duplicated_ref_ids.add(external_document_ref.document_ref_id)
        seen_ref_ids.add(external_document_ref.document_ref_id)

    if duplicated_ref_ids:
        validation_messages.append(
            ValidationMessage(
                f"every external document ref id must be unique within the document, "
                f"but found the following duplicates: {sorted(duplicated_ref_ids)}",
                ValidationContext(spdx_id=document_id, element_type=SpdxElementType.DOCUMENT),
            )
        )

    source = _CatalogSnapshot(external_catalog)
    external_documents: Dict[str, Document] = {}
    for external_document_ref in external_document_refs:
        external_document = _retrieve_external_document(
            external_document_ref, source, document_id, validation_messages
        )
        if external_document is not None:
            external_documents[external_document_ref.document_ref_id] = external_document

    declared_ref_ids = {external_document_ref.document_ref_id for external_document_ref in external_document_refs}
    for relationship in document.relationships:
        for spdx_id in [relationship.spdx_element_id, relationship.related_spdx_element_id]:
            if not isinstance(spdx_id, str) or spdx_id.count(":") != 1:
                continue
            external_ref_id, external_spdx_id = spdx_id.split(":")
            if not is_valid_external_doc_ref_id(external_ref_id) or not is_valid_internal_spdx_id(external_spdx_id):
                continue  # malformed ids are already reported by the local validation
            if external_ref_id not in declared_ref_ids:
                continue  # undeclared external document refs are already reported by the local validation
            external_document = external_documents.get(external_ref_id)
            if external_document is None:
                continue  # the failure to retrieve the external document has already been reported
            if external_spdx_id not in get_list_of_all_spdx_ids(external_document):
                validation_messages.append(
                    ValidationMessage(
                        f'did not find the referenced spdx_id "{external_spdx_id}" in the external document '
                        f'referenced by "{external_ref_id}"',
                        ValidationContext(element_type=SpdxElementType.RELATIONSHIP, full_element=relationship),
                    )
                )

    return validation_messages


def _retrieve_external_document(
    external_document_ref: ExternalDocumentRef,
    source: _CatalogSnapshot,
    parent_id: str,
    validation_messages: List[ValidationMessage],
) -> Optional[Document]:
    """
    Retrieves and verifies the external document declared by the provided ExternalDocumentRef. Returns the
    parsed document on success; otherwise appends a ValidationMessage carrying the reference's
    document_ref_id to the provided list and returns None.
    """
    document_ref_id = external_document_ref.document_ref_id
    document_uri = external_document_ref.document_uri
    context = ValidationContext(
        parent_id=parent_id, element_type=SpdxElementType.EXTERNAL_DOCUMENT_REF, full_element=external_document_ref
    )

    try:
        raw_document = source.load(document_uri)
    except Exception as exc:
        validation_messages.append(
            ValidationMessage(
                f'could not load the external document "{document_uri}" referenced by "{document_ref_id}": {exc}',
                context,
            )
        )
        return None

    if not isinstance(raw_document, bytes):
        validation_messages.append(
            ValidationMessage(
                f'the external document "{document_uri}" referenced by "{document_ref_id}" was not returned '
                f"as bytes, but as {type(raw_document).__name__}",
                context,
            )
        )
        return None

    checksum = external_document_ref.checksum
    if checksum.algorithm == ChecksumAlgorithm.SHA256 and hashlib.sha256(raw_document).hexdigest() != checksum.value:
        validation_messages.append(
            ValidationMessage(
                f'the declared SHA256 checksum of the external document "{document_uri}" referenced by '
                f'"{document_ref_id}" does not match the SHA256 checksum of the retrieved document',
                context,
            )
        )
        return None

    try:
        external_document = _parse_external_document(raw_document)
    except Exception as exc:
        validation_messages.append(
            ValidationMessage(
                f'could not parse the external document "{document_uri}" referenced by "{document_ref_id}": {exc}',
                context,
            )
        )
        return None

    document_namespace = external_document.creation_info.document_namespace
    if document_namespace != document_uri:
        validation_messages.append(
            ValidationMessage(
                f'the external document referenced by "{document_ref_id}" has the documentNamespace '
                f'"{document_namespace}", but the declared uri is "{document_uri}"',
                context,
            )
        )
        return None

    # only directly referenced documents are checked, so the external document is validated
    # without an external catalog
    external_validation_messages = validate_full_spdx_document(external_document)
    if external_validation_messages:
        validation_messages.append(
            ValidationMessage(
                f'the external document "{document_uri}" referenced by "{document_ref_id}" is not valid: '
                f"{external_validation_messages}",
                context,
            )
        )
        return None

    return external_document


def _parse_external_document(raw_document: bytes) -> Document:
    document_dict = json.loads(raw_document.decode("utf-8"), object_pairs_hook=remove_json_control_chars_hook)
    return JsonLikeDictParser().parse(document_dict)
