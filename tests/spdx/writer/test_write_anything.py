# SPDX-FileCopyrightText: 2026 spdx contributors
#
# SPDX-License-Identifier: Apache-2.0
import hashlib
import json
import os

import pytest

from spdx_tools.spdx.model import Checksum, ChecksumAlgorithm
from spdx_tools.spdx.validation.document_validator import ExternalDocumentCatalog
from spdx_tools.spdx.writer.write_anything import write_file
from tests.spdx.fixtures import creation_info_fixture, document_fixture, external_document_ref_fixture

# the repository's JSON example serves as the externally referenced document
EXTERNAL_DOCUMENT_FILE = os.path.join(os.path.dirname(__file__), "../data/SPDXJSONExample-v2.3.spdx.json")
EXTERNAL_DOCUMENT_URI = "http://spdx.org/spdxdocs/spdx-example-444504E0-4F89-41D3-9A0C-0305E82C3301"


def external_document_bytes() -> bytes:
    with open(EXTERNAL_DOCUMENT_FILE, "rb") as file:
        return file.read()


def valid_external_document_ref():
    checksum = Checksum(ChecksumAlgorithm.SHA256, hashlib.sha256(external_document_bytes()).hexdigest())
    return external_document_ref_fixture(
        document_ref_id="DocumentRef-external", document_uri=EXTERNAL_DOCUMENT_URI, checksum=checksum
    )


def document_with_external_ref(external_document_ref):
    return document_fixture(creation_info=creation_info_fixture(external_document_refs=[external_document_ref]))


def catalog() -> ExternalDocumentCatalog:
    return ExternalDocumentCatalog(load=lambda uri: {EXTERNAL_DOCUMENT_URI: external_document_bytes()}[uri])


@pytest.fixture
def temporary_file_path() -> str:
    temporary_file_path = "temp_test_write_anything_output.spdx.json"
    yield temporary_file_path
    if os.path.exists(temporary_file_path):
        os.remove(temporary_file_path)


def test_write_file_with_external_catalog_writes_document(temporary_file_path: str):
    document = document_with_external_ref(valid_external_document_ref())

    write_file(document, temporary_file_path, external_catalog=catalog())

    with open(temporary_file_path, encoding="utf-8") as written_file:
        written_json = json.load(written_file)
    assert written_json["name"] == document.creation_info.name
    assert written_json["externalDocumentRefs"][0]["externalDocumentId"] == "DocumentRef-external"


def test_write_file_with_external_catalog_invalid_document_leaves_existing_file_untouched(temporary_file_path: str):
    with open(temporary_file_path, "w", encoding="utf-8") as file:
        file.write("ORIGINAL CONTENT")
    invalid_checksum = Checksum(ChecksumAlgorithm.SHA256, "0" * 64)
    external_document_ref = external_document_ref_fixture(
        document_ref_id="DocumentRef-external", document_uri=EXTERNAL_DOCUMENT_URI, checksum=invalid_checksum
    )
    document = document_with_external_ref(external_document_ref)

    with pytest.raises(ValueError) as error:
        write_file(document, temporary_file_path, external_catalog=catalog())
    assert "Document is not valid" in error.value.args[0]

    with open(temporary_file_path, encoding="utf-8") as file:
        assert file.read() == "ORIGINAL CONTENT"


def test_write_file_with_external_catalog_invalid_document_does_not_create_file(temporary_file_path: str):
    invalid_checksum = Checksum(ChecksumAlgorithm.SHA256, "0" * 64)
    external_document_ref = external_document_ref_fixture(
        document_ref_id="DocumentRef-external", document_uri=EXTERNAL_DOCUMENT_URI, checksum=invalid_checksum
    )
    document = document_with_external_ref(external_document_ref)

    with pytest.raises(ValueError):
        write_file(document, temporary_file_path, external_catalog=catalog())

    assert not os.path.exists(temporary_file_path)


def test_write_file_with_external_catalog_and_validate_false_raises(temporary_file_path: str):
    document = document_with_external_ref(valid_external_document_ref())

    with pytest.raises(ValueError):
        write_file(document, temporary_file_path, validate=False, external_catalog=catalog())

    assert not os.path.exists(temporary_file_path)


def test_write_file_without_external_catalog_behaves_as_before(temporary_file_path: str):
    document = document_fixture()

    write_file(document, temporary_file_path)

    with open(temporary_file_path, encoding="utf-8") as written_file:
        written_json = json.load(written_file)
    assert written_json["name"] == document.creation_info.name

    document.creation_info.spdx_id = "InvalidId"
    with pytest.raises(ValueError):
        write_file(document, temporary_file_path)
