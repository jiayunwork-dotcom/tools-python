# SPDX-FileCopyrightText: 2022 spdx contributors
#
# SPDX-License-Identifier: Apache-2.0
from dataclasses import field
from datetime import datetime

from beartype.typing import List, Optional

from spdx_tools.common.typing.dataclass_with_properties import dataclass_with_properties
from spdx_tools.common.typing.type_checks import check_types_and_set_values
from spdx_tools.spdx.model import (
    Actor,
    Annotation,
    ExternalDocumentRef,
    ExtractedLicensingInfo,
    File,
    Package,
    Relationship,
    Snippet,
    Version,
)


@dataclass_with_properties
class CreationInfo:
    spdx_version: str
    spdx_id: str
    name: str
    document_namespace: str
    creators: List[Actor]
    created: datetime
    creator_comment: Optional[str] = None
    data_license: str = "CC0-1.0"
    external_document_refs: List[ExternalDocumentRef] = field(default_factory=list)
    license_list_version: Optional[Version] = None
    document_comment: Optional[str] = None

    def __init__(
        self,
        spdx_version: str,
        spdx_id: str,
        name: str,
        document_namespace: str,
        creators: List[Actor],
        created: datetime,
        creator_comment: Optional[str] = None,
        data_license: str = "CC0-1.0",
        external_document_refs: List[ExternalDocumentRef] | None = None,
        license_list_version: Optional[Version] = None,
        document_comment: Optional[str] = None,
    ):
        external_document_refs = [] if external_document_refs is None else external_document_refs
        check_types_and_set_values(self, locals())


@dataclass_with_properties
class Document:
    creation_info: CreationInfo

    packages: List[Package] = field(default_factory=list)
    files: List[File] = field(default_factory=list)
    snippets: List[Snippet] = field(default_factory=list)
    annotations: List[Annotation] = field(default_factory=list)
    relationships: List[Relationship] = field(default_factory=list)
    extracted_licensing_info: List[ExtractedLicensingInfo] = field(default_factory=list)

    def __init__(
        self,
        creation_info: CreationInfo,
        packages: List[Package] | None = None,
        files: List[File] | None = None,
        snippets: List[Snippet] | None = None,
        annotations: List[Annotation] | None = None,
        relationships: List[Relationship] | None = None,
        extracted_licensing_info: List[ExtractedLicensingInfo] | None = None,
    ):
        packages = [] if packages is None else packages
        files = [] if files is None else files
        snippets = [] if snippets is None else snippets
        annotations = [] if annotations is None else annotations
        relationships = [] if relationships is None else relationships
        extracted_licensing_info = [] if extracted_licensing_info is None else extracted_licensing_info
        check_types_and_set_values(self, locals())

    def public_dependency_view(self, public_ids: List[str]) -> "Document":
        """
        Return a new, independent :class:`Document` containing only the selected public packages and
        the dependency information between them.

        The source graph consists only of ``DEPENDS_ON`` relationships whose two endpoints are
        packages of this document, directed from ``spdx_element_id`` to
        ``related_spdx_element_id``. Every public package keeps its ID and name and is emitted with
        ``files_analyzed=False`` and ``download_location=NOASSERTION``. Dependency paths that cross
        internal packages are represented by anonymous ``transit`` packages with IDs
        ``SPDXRef-Transit-<positive integer>`` (or by direct edges). The view inherits the source
        creation information with cleared external document references, ``creator_comment`` and
        ``document_comment``; its relationships are only package-to-package ``DEPENDS_ON`` edges and
        document-to-public-package ``DESCRIBES`` relationships, all without comments.

        For any two distinct public packages, a dependency path from the first to the second exists
        in the source graph if and only if it exists in the returned view; original direct edges
        between public packages are preserved and duplicate edges are collapsed.

        Raises ``ValueError`` if this document's SPDX version is not ``SPDX-2.3`` or if
        ``public_ids`` is not a non-empty, duplicate-free list of SPDX IDs of packages in this
        document. The source document and any previously created views are not modified.
        """
        from spdx_tools.spdx.public_dependency_view import build_public_dependency_view

        return build_public_dependency_view(self, public_ids)
