#  SPDX-FileCopyrightText: 2026 spdx contributors
#
#  SPDX-License-Identifier: Apache-2.0
"""
Usage example: sharing a public dependency view with a cooperation partner.

The repository fixture ``tests/spdx/data/PublicDependencyGraph-v2.3.spdx.json`` models a package
graph in which four public packages are connected through internal packages (including an internal
cycle and a duplicated direct edge). ``Document.public_dependency_view`` hides the internal package
records while preserving every dependency path between the public packages;
``validate_public_dependency_view`` checks the resulting view and the write/read round-trip.

Run it with the package installed (or with ``PYTHONPATH=src``):

    python examples/spdx2_public_dependency_view.py
"""
import logging
import os
from typing import List

from spdx_tools.spdx.parser.parse_anything import parse_file
from spdx_tools.spdx.validation.document_validator import validate_public_dependency_view
from spdx_tools.spdx.writer.write_anything import write_file

logging.basicConfig(level=logging.INFO, format="%(message)s")

# The repository's package-relationship fixture: public packages are PublicAlpha ... PublicDelta,
# the other packages (InternalCore, InternalRuntime, InternalCycleA/B) are internal.
input_path = os.path.join(
    os.path.dirname(__file__), "..", "tests", "spdx", "data", "PublicDependencyGraph-v2.3.spdx.json"
)
source = parse_file(os.path.abspath(input_path))

# The IDs of the packages that may be shared with the partner. They must be non-empty, unique and
# each must be the SPDX ID of a package in the source document; the source must be SPDX-2.3.
public_ids: List[str] = [
    "SPDXRef-PublicAlpha",
    "SPDXRef-PublicBeta",
    "SPDXRef-PublicGamma",
    "SPDXRef-PublicDelta",
]

# Build an independent new Document: internal records are removed and paths crossing internal
# packages are represented by anonymous "transit" packages (SPDXRef-Transit-<positive integer>).
view = source.public_dependency_view(public_ids)

# The validator checks the view's structure and reachability equivalence and runs the full document
# validation. An empty list means the view conforms to the public-dependency-view rules.
validation_messages = validate_public_dependency_view(source, view, public_ids)
for message in validation_messages:
    logging.warning(message.validation_message)
assert validation_messages == [], "the generated public dependency view must be valid"

logging.info("Public packages in the view:")
for package in view.packages:
    if package.spdx_id in public_ids:
        logging.info("  %s (%s)", package.spdx_id, package.name)
logging.info("Anonymous transit packages replacing internal packages:")
for package in view.packages:
    if package.spdx_id not in public_ids:
        logging.info("  %s named %r", package.spdx_id, package.name)
logging.info("Relationships in the view:")
for relationship in view.relationships:
    logging.info(
        "  %s %s -> %s",
        relationship.spdx_element_id,
        relationship.relationship_type.name,
        relationship.related_spdx_element_id,
    )

# Serialize the view as SPDX JSON (write_file validates first) and read it back, exactly as a
# partner tool would consume the file. The round-tripped document must pass the same review.
output_path = "public_dependency_view.spdx.json"
write_file(view, output_path)
reparsed_view = parse_file(output_path)
round_trip_messages = validate_public_dependency_view(source, reparsed_view, public_ids)
assert round_trip_messages == [], "the written and re-parsed view must pass the review"
logging.info("Wrote and re-read %s; review passed with no validation messages.", output_path)

# The source document and the new view are independent: modifying the view never touches the source.
assert source is not view
assert source.creation_info is not view.creation_info
assert len(source.packages) == 8
assert len(view.packages) == 8  # 4 public packages + 4 transit packages
