# SPDX-FileCopyrightText: 2026 spdx contributors
#
# SPDX-License-Identifier: Apache-2.0
import hashlib
import json
import os
import threading
import time

from spdx_tools.spdx.model import Checksum, ChecksumAlgorithm, Document, Relationship, RelationshipType
from spdx_tools.spdx.validation.document_validator import ExternalDocumentCatalog, validate_full_spdx_document
from tests.spdx.fixtures import (
    creation_info_fixture,
    document_fixture,
    external_document_ref_fixture,
    relationship_fixture,
)

# the repository's JSON example serves as the externally referenced document
EXTERNAL_DOCUMENT_FILE = os.path.join(os.path.dirname(__file__), "../data/SPDXJSONExample-v2.3.spdx.json")
EXTERNAL_DOCUMENT_URI = "http://spdx.org/spdxdocs/spdx-example-444504E0-4F89-41D3-9A0C-0305E82C3301"
SECOND_EXTERNAL_DOCUMENT_URI = "https://supplier.example.com/spdxdocs/other-document"


def external_document_bytes() -> bytes:
    with open(EXTERNAL_DOCUMENT_FILE, "rb") as file:
        return file.read()


def make_external_document_bytes(namespace: str) -> bytes:
    """Returns the repository's JSON example with a different documentNamespace, as UTF-8 JSON bytes."""
    document_dict = json.loads(external_document_bytes().decode("utf-8"))
    document_dict["documentNamespace"] = namespace
    return json.dumps(document_dict).encode("utf-8")


def bytes_served_for(uri: str) -> bytes:
    if uri == EXTERNAL_DOCUMENT_URI:
        return external_document_bytes()
    return make_external_document_bytes(uri)


def sha256_checksum(raw_bytes: bytes) -> Checksum:
    return Checksum(ChecksumAlgorithm.SHA256, hashlib.sha256(raw_bytes).hexdigest())


def valid_external_document_ref(document_ref_id="DocumentRef-external", document_uri=EXTERNAL_DOCUMENT_URI):
    """An ExternalDocumentRef whose declared SHA256 matches the bytes served for the declared URI."""
    return external_document_ref_fixture(
        document_ref_id=document_ref_id,
        document_uri=document_uri,
        checksum=sha256_checksum(bytes_served_for(document_uri)),
    )


def document_with_external_ref(external_document_ref, relationships=None) -> Document:
    if relationships is None:
        relationships = [relationship_fixture()]
    return document_fixture(
        creation_info=creation_info_fixture(external_document_refs=[external_document_ref]),
        relationships=relationships,
    )


def catalog_for(documents_by_uri) -> ExternalDocumentCatalog:
    return ExternalDocumentCatalog(load=lambda uri: documents_by_uri[uri])


def test_valid_document_with_external_references():
    external_document_ref = valid_external_document_ref()
    document = document_with_external_ref(
        external_document_ref,
        relationships=[
            relationship_fixture(),
            Relationship("SPDXRef-File", RelationshipType.DEPENDS_ON, "DocumentRef-external:SPDXRef-Package"),
            Relationship("DocumentRef-external:SPDXRef-File", RelationshipType.COPY_OF, "SPDXRef-File"),
        ],
    )
    catalog = catalog_for({EXTERNAL_DOCUMENT_URI: external_document_bytes()})

    assert validate_full_spdx_document(document, external_catalog=catalog) == []


def test_validation_without_external_catalog_is_unchanged():
    external_document_ref = external_document_ref_fixture(
        document_ref_id="DocumentRef-external", document_uri=EXTERNAL_DOCUMENT_URI
    )
    document = document_with_external_ref(
        external_document_ref,
        relationships=[
            relationship_fixture(),
            Relationship("SPDXRef-File", RelationshipType.DEPENDS_ON, "DocumentRef-external:SPDXRef-DoesNotExist"),
        ],
    )

    # without a catalog the external reference is not resolved, so no messages are expected
    assert validate_full_spdx_document(document) == []


def test_external_document_ref_ids_must_be_unique():
    first_ref = valid_external_document_ref(document_ref_id="DocumentRef-duplicate")
    second_ref = valid_external_document_ref(document_ref_id="DocumentRef-duplicate")
    document = document_fixture(creation_info=creation_info_fixture(external_document_refs=[first_ref, second_ref]))
    catalog = catalog_for({EXTERNAL_DOCUMENT_URI: external_document_bytes()})

    validation_messages = validate_full_spdx_document(document, external_catalog=catalog)

    assert len(validation_messages) == 1
    assert validation_messages[0].validation_message == (
        "every external document ref id must be unique within the document, "
        "but found the following duplicates: ['DocumentRef-duplicate']"
    )


def test_missing_external_document_and_local_validation_still_runs():
    external_document_ref = valid_external_document_ref()
    # a document that is also locally invalid: several elements, but no DESCRIBES relationship
    document = document_with_external_ref(external_document_ref, relationships=[])
    catalog = catalog_for({})  # the load callable raises KeyError for the declared uri

    validation_messages = validate_full_spdx_document(document, external_catalog=catalog)

    assert len(validation_messages) == 2
    local_message, external_message = validation_messages
    assert "there must be at least one relationship" in local_message.validation_message
    assert external_message.validation_message.startswith(
        f'could not load the external document "{EXTERNAL_DOCUMENT_URI}" referenced by "DocumentRef-external"'
    )
    assert external_message.context.full_element == external_document_ref


def test_load_returning_non_bytes():
    external_document_ref = valid_external_document_ref()
    document = document_with_external_ref(external_document_ref)
    catalog = ExternalDocumentCatalog(load=lambda uri: "a string is not bytes")

    validation_messages = validate_full_spdx_document(document, external_catalog=catalog)

    assert len(validation_messages) == 1
    assert validation_messages[0].validation_message == (
        f'the external document "{EXTERNAL_DOCUMENT_URI}" referenced by "DocumentRef-external" '
        "was not returned as bytes, but as str"
    )


def test_sha256_checksum_mismatch():
    external_document_ref = external_document_ref_fixture(
        document_ref_id="DocumentRef-external",
        document_uri=EXTERNAL_DOCUMENT_URI,
        checksum=Checksum(ChecksumAlgorithm.SHA256, "0" * 64),
    )
    document = document_with_external_ref(external_document_ref)
    catalog = catalog_for({EXTERNAL_DOCUMENT_URI: external_document_bytes()})

    validation_messages = validate_full_spdx_document(document, external_catalog=catalog)

    assert len(validation_messages) == 1
    assert validation_messages[0].validation_message == (
        f'the declared SHA256 checksum of the external document "{EXTERNAL_DOCUMENT_URI}" referenced by '
        '"DocumentRef-external" does not match the SHA256 checksum of the retrieved document'
    )


def test_unparseable_external_document():
    raw_document = b"this is not json"
    external_document_ref = external_document_ref_fixture(
        document_ref_id="DocumentRef-external",
        document_uri=EXTERNAL_DOCUMENT_URI,
        checksum=sha256_checksum(raw_document),
    )
    document = document_with_external_ref(external_document_ref)
    catalog = catalog_for({EXTERNAL_DOCUMENT_URI: raw_document})

    validation_messages = validate_full_spdx_document(document, external_catalog=catalog)

    assert len(validation_messages) == 1
    assert validation_messages[0].validation_message.startswith(
        f'could not parse the external document "{EXTERNAL_DOCUMENT_URI}" referenced by "DocumentRef-external"'
    )


def test_non_utf8_external_document():
    raw_document = b"\xff\xfe not utf-8"
    external_document_ref = external_document_ref_fixture(
        document_ref_id="DocumentRef-external",
        document_uri=EXTERNAL_DOCUMENT_URI,
        checksum=sha256_checksum(raw_document),
    )
    document = document_with_external_ref(external_document_ref)
    catalog = catalog_for({EXTERNAL_DOCUMENT_URI: raw_document})

    validation_messages = validate_full_spdx_document(document, external_catalog=catalog)

    assert len(validation_messages) == 1
    assert validation_messages[0].validation_message.startswith(
        f'could not parse the external document "{EXTERNAL_DOCUMENT_URI}" referenced by "DocumentRef-external"'
    )


def test_document_namespace_must_match_declared_uri():
    declared_uri = "https://supplier.example.com/spdxdocs/declared-uri"
    external_document_ref = external_document_ref_fixture(
        document_ref_id="DocumentRef-external",
        document_uri=declared_uri,
        checksum=sha256_checksum(external_document_bytes()),
    )
    document = document_with_external_ref(external_document_ref)
    # the document served for the declared uri carries a different documentNamespace
    catalog = catalog_for({declared_uri: external_document_bytes()})

    validation_messages = validate_full_spdx_document(document, external_catalog=catalog)

    assert len(validation_messages) == 1
    assert validation_messages[0].validation_message == (
        'the external document referenced by "DocumentRef-external" has the documentNamespace '
        f'"{EXTERNAL_DOCUMENT_URI}", but the declared uri is "{declared_uri}"'
    )


def test_external_document_must_be_valid():
    document_dict = json.loads(external_document_bytes().decode("utf-8"))
    document_dict["spdxVersion"] = "SPDX-2.1"  # an unsupported version makes the external document invalid
    raw_document = json.dumps(document_dict).encode("utf-8")
    external_document_ref = external_document_ref_fixture(
        document_ref_id="DocumentRef-external",
        document_uri=EXTERNAL_DOCUMENT_URI,
        checksum=sha256_checksum(raw_document),
    )
    document = document_with_external_ref(external_document_ref)
    catalog = catalog_for({EXTERNAL_DOCUMENT_URI: raw_document})

    validation_messages = validate_full_spdx_document(document, external_catalog=catalog)

    assert len(validation_messages) == 1
    assert validation_messages[0].validation_message.startswith(
        f'the external document "{EXTERNAL_DOCUMENT_URI}" referenced by "DocumentRef-external" is not valid'
    )


def test_relationship_to_missing_external_spdx_id():
    external_document_ref = valid_external_document_ref()
    relationship = Relationship(
        "SPDXRef-File", RelationshipType.DEPENDS_ON, "DocumentRef-external:SPDXRef-DoesNotExist"
    )
    document = document_with_external_ref(external_document_ref, relationships=[relationship_fixture(), relationship])
    catalog = catalog_for({EXTERNAL_DOCUMENT_URI: external_document_bytes()})

    validation_messages = validate_full_spdx_document(document, external_catalog=catalog)

    assert len(validation_messages) == 1
    assert validation_messages[0].validation_message == (
        'did not find the referenced spdx_id "SPDXRef-DoesNotExist" in the external document '
        'referenced by "DocumentRef-external"'
    )
    assert validation_messages[0].context.full_element == relationship


def test_each_uri_is_loaded_at_most_once_per_validation_and_refetched_by_the_next_validation():
    first_ref = valid_external_document_ref(document_ref_id="DocumentRef-first")
    second_ref = valid_external_document_ref(document_ref_id="DocumentRef-second")
    document = document_fixture(creation_info=creation_info_fixture(external_document_refs=[first_ref, second_ref]))
    loaded_uris = []

    def load(uri):
        loaded_uris.append(uri)
        return external_document_bytes()

    catalog = ExternalDocumentCatalog(load=load)

    assert validate_full_spdx_document(document, external_catalog=catalog) == []
    assert loaded_uris == [EXTERNAL_DOCUMENT_URI]

    assert validate_full_spdx_document(document, external_catalog=catalog) == []
    assert loaded_uris == [EXTERNAL_DOCUMENT_URI, EXTERNAL_DOCUMENT_URI]


def test_only_directly_referenced_documents_are_checked():
    external_document_ref = valid_external_document_ref()
    document = document_with_external_ref(external_document_ref)
    loaded_uris = []

    def load(uri):
        loaded_uris.append(uri)
        return external_document_bytes()

    catalog = ExternalDocumentCatalog(load=load)

    # the referenced example document itself declares DocumentRef-spdx-tool-1.2, pointing to
    # "http://spdx.org/spdxdocs/spdx-tools-v1.2-3F2504E0-4F89-41D3-9A0C-0305E82C3301"; that document
    # is not part of the catalog and must not be fetched
    assert validate_full_spdx_document(document, external_catalog=catalog) == []
    assert loaded_uris == [EXTERNAL_DOCUMENT_URI]


def test_replace_returns_none_and_swaps_the_source():
    catalog = ExternalDocumentCatalog(load=lambda uri: b"old bytes")

    assert catalog.replace(load=lambda uri: external_document_bytes()) is None

    document = document_with_external_ref(valid_external_document_ref())
    assert validate_full_spdx_document(document, external_catalog=catalog) == []


def test_validation_started_before_a_swap_finishes_with_the_old_source():
    first_uri = EXTERNAL_DOCUMENT_URI
    second_uri = SECOND_EXTERNAL_DOCUMENT_URI
    old_documents = {first_uri: bytes_served_for(first_uri), second_uri: bytes_served_for(second_uri)}
    new_documents = {first_uri: b"garbage", second_uri: b"also garbage"}
    old_load_calls, new_load_calls = [], []

    def old_load(uri):
        old_load_calls.append(uri)
        if len(old_load_calls) == 1:
            # the supplier swaps the source in the middle of the running validation
            catalog.replace(new_load)
        return old_documents[uri]

    def new_load(uri):
        new_load_calls.append(uri)
        return new_documents[uri]

    catalog = ExternalDocumentCatalog(load=old_load)
    document = document_fixture(
        creation_info=creation_info_fixture(
            external_document_refs=[
                valid_external_document_ref("DocumentRef-first", first_uri),
                valid_external_document_ref("DocumentRef-second", second_uri),
            ]
        )
    )

    validation_messages = validate_full_spdx_document(document, external_catalog=catalog)

    # the running validation consistently used the old source and did not mix in the new one
    assert validation_messages == []
    assert sorted(old_load_calls) == [first_uri, second_uri]
    assert new_load_calls == []

    # the next validation uses the new source
    catalog.replace(lambda uri: old_documents[uri])
    assert validate_full_spdx_document(document, external_catalog=catalog) == []


def test_replace_does_not_wait_for_pending_loads_and_new_validations_use_the_new_source():
    release_pending_load = threading.Event()
    old_load_calls, new_load_calls = [], []

    def old_load(uri):
        old_load_calls.append(uri)
        release_pending_load.wait(timeout=30)
        return external_document_bytes()

    def new_load(uri):
        new_load_calls.append(uri)
        return external_document_bytes()

    catalog = ExternalDocumentCatalog(load=old_load)
    document = document_with_external_ref(valid_external_document_ref())

    first_validation_messages = []
    first_validation = threading.Thread(
        target=lambda: first_validation_messages.extend(
            validate_full_spdx_document(document, external_catalog=catalog)
        )
    )
    first_validation.start()
    # wait until the first validation is blocked inside the old load callable
    while not old_load_calls:
        time.sleep(0.01)

    # swapping the source returns immediately, without waiting for the pending old load
    start = time.monotonic()
    assert catalog.replace(new_load) is None
    assert time.monotonic() - start < 5

    # a validation started after the swap completes with the new source, even though the old
    # load call is still pending
    assert validate_full_spdx_document(document, external_catalog=catalog) == []
    assert new_load_calls == [EXTERNAL_DOCUMENT_URI]

    # the validation that started before the swap finishes with the old source
    release_pending_load.set()
    first_validation.join(timeout=30)
    assert first_validation_messages == []
    assert old_load_calls == [EXTERNAL_DOCUMENT_URI]
