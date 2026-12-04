#  SPDX-FileCopyrightText: 2026 spdx contributors
#
#  SPDX-License-Identifier: Apache-2.0
import hashlib
from os import path

from spdx_tools.spdx.model import Checksum, ChecksumAlgorithm
from spdx_tools.spdx.parser.parse_anything import parse_file
from spdx_tools.spdx.validation.document_validator import ExternalDocumentCatalog, validate_full_spdx_document
from spdx_tools.spdx.writer.write_anything import write_file

# This example demonstrates how to validate the external document references of a document against
# a swappable source of external documents (ExternalDocumentCatalog), and how to write the document
# with the same checks applied.

# The document we want to check. It declares an ExternalDocumentRef (DocumentRef-spdx-tool-1.2) and
# relates to an element of the referenced document.
input_path = path.join(path.dirname(__file__), "..", "tests", "spdx", "data", "SPDXJSONExample-v2.3.spdx.json")
document = parse_file(input_path)

# An ExternalDocumentCatalog provides the referenced external documents. Its load callable receives
# a declared document URI and returns the document as UTF-8 JSON raw bytes, or raises KeyError if
# the URI is unknown. Here we serve the repository's JSON example from disk; in a real scenario the
# documents would be fetched from the supplier, e.g. via HTTP.
external_document_path = input_path
with open(external_document_path, "rb") as file:
    external_document_bytes = file.read()
external_document_uri = parse_file(external_document_path).creation_info.document_namespace

documents_by_uri = {external_document_uri: external_document_bytes}
catalog = ExternalDocumentCatalog(load=lambda uri: documents_by_uri[uri])

# The document's ExternalDocumentRef must declare the URI under which the catalog serves the
# external document, and the SHA256 of the served raw bytes.
external_document_ref = document.creation_info.external_document_refs[0]
external_document_ref.document_uri = external_document_uri
external_document_ref.checksum = Checksum(
    ChecksumAlgorithm.SHA256, hashlib.sha256(external_document_bytes).hexdigest()
)

# Every "DocumentRef-X:SPDXRef-Y" in the document's relationships must resolve to an SPDXRef-Y
# contained in the document referenced by DocumentRef-X.
relationship = next(
    rel
    for rel in document.relationships
    if isinstance(rel.related_spdx_element_id, str) and rel.related_spdx_element_id.startswith("DocumentRef-")
)
relationship.related_spdx_element_id = f"{external_document_ref.document_ref_id}:SPDXRef-Package"

# Validate the document including its external references. Each declared URI is loaded at most once
# per validation run, and only directly referenced documents are checked.
validation_messages = validate_full_spdx_document(document, external_catalog=catalog)
assert validation_messages == []

# write_file applies the same checks when an external_catalog is provided. If the document is
# invalid, a ValueError is raised and the target file is left unchanged (and not created).
write_file(document, "spdx_document_with_external_refs.spdx.json", external_catalog=catalog)

# When the supplier swaps their source, replace it atomically. Validations that are already running
# finish with the previous source; validations started afterwards use the new one.
new_documents_by_uri = dict(documents_by_uri)
catalog.replace(load=lambda uri: new_documents_by_uri[uri])
