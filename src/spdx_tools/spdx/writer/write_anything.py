# SPDX-FileCopyrightText: 2022 spdx contributors
#
# SPDX-License-Identifier: Apache-2.0
from spdx_tools.spdx.formats import FileFormat, file_name_to_format
from spdx_tools.spdx.model import Document
from spdx_tools.spdx.validation.document_validator import ExternalDocumentCatalog, validate_full_spdx_document
from spdx_tools.spdx.writer.json import json_writer
from spdx_tools.spdx.writer.rdf import rdf_writer
from spdx_tools.spdx.writer.tagvalue import tagvalue_writer
from spdx_tools.spdx.writer.xml import xml_writer
from spdx_tools.spdx.writer.yaml import yaml_writer


def write_file(
    document: Document, file_name: str, validate: bool = True, external_catalog: ExternalDocumentCatalog | None = None
):
    """
    Writes the document to a file in the format determined by the file name's extension. Unless validate is
    set to False, the document is validated before serialization and a ValueError is raised if it is invalid.

    If an ExternalDocumentCatalog is provided, the document's external document references are verified
    against the catalog as part of the validation (see validate_full_spdx_document). In that case validation
    cannot be disabled: passing validate=False together with an external_catalog raises a ValueError.
    The target file is only touched if the document is valid; on failure it is left unchanged and is not
    created if it does not exist.

    Usage:
        catalog = ExternalDocumentCatalog(load=lambda uri: json_bytes_by_uri[uri])
        write_file(document, "document.spdx.json", external_catalog=catalog)
    """
    if external_catalog is not None:
        if not validate:
            raise ValueError(
                "write_file() was called with an external_catalog and validate=False, "
                "but external document references can only be verified when validation is enabled."
            )
        validation_messages = validate_full_spdx_document(document, external_catalog=external_catalog)
        if validation_messages:
            raise ValueError(f"Document is not valid. The following errors were detected: {validation_messages}")
        # the document has just been validated, so it must not be validated again during serialization
        validate = False

    output_format = file_name_to_format(file_name)
    if output_format == FileFormat.JSON:
        json_writer.write_document_to_file(document, file_name, validate)
    elif output_format == FileFormat.YAML:
        yaml_writer.write_document_to_file(document, file_name, validate)
    elif output_format == FileFormat.XML:
        xml_writer.write_document_to_file(document, file_name, validate)
    elif output_format == FileFormat.TAG_VALUE:
        tagvalue_writer.write_document_to_file(document, file_name, validate)
    elif output_format == FileFormat.RDF_XML:
        rdf_writer.write_document_to_file(document, file_name, validate)
