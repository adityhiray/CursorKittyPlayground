"""Fail-closed document preview policy and output validation.

Document extraction is intentionally unavailable until an independent reviewer
validates OS-enforced network isolation for every process in that pipeline.
This module accepts no document path or bytes, so it cannot read a document.
"""
from dataclasses import dataclass
import unicodedata


DOCUMENT_PREVIEW_ENABLED = False
SUPPORTED_DOCUMENT_TYPES = frozenset({"txt", "pdf", "docx", "csv"})
ALLOWED_CATEGORIES = frozenset({
    "Academic", "Finance", "Personal", "Travel", "Work", "Other", "Needs review",
})
ALLOWED_DESTINATIONS = frozenset({
    "Documents", "Study / Research", "Finance", "Travel", "Career", "Work",
    "Personal", "Other", "Needs review",
})
MAX_SUMMARY_CHARS = 480
MAX_SUGGESTED_NAME_CHARS = 120


class DocumentPreviewUnavailable(RuntimeError):
    """The complete document-processing isolation boundary is not approved."""


class DocumentOutputViolation(ValueError):
    """Untrusted model output crossed a document metadata allowlist."""


@dataclass(frozen=True)
class DocumentProposal:
    summary: str
    category: str
    suggested_filename: str
    suggested_folder: str


def request_document_preview(*_args, **_kwargs):
    """Refuse before accepting or opening any document data."""
    raise DocumentPreviewUnavailable(
        "Document preview is disabled until independent validation confirms OS-enforced "
        "network isolation for extraction, inference, and every broker process."
    )


def validate_document_proposal(payload, source_extension):
    """Validate untrusted model metadata; never interpret suggestions as paths."""
    if not isinstance(payload, dict) or set(payload) != {
        "summary", "category", "suggested_filename", "suggested_folder",
    }:
        raise DocumentOutputViolation("Document model output has an unexpected shape.")
    extension = str(source_extension).casefold().lstrip(".")
    if extension not in SUPPORTED_DOCUMENT_TYPES:
        raise DocumentOutputViolation("Unsupported document type.")
    summary = payload["summary"]
    category = payload["category"]
    filename = payload["suggested_filename"]
    folder = payload["suggested_folder"]
    if type(summary) is not str or not summary.strip() or len(summary) > MAX_SUMMARY_CHARS:
        raise DocumentOutputViolation("Summary is empty or exceeds its limit.")
    if any(unicodedata.category(char).startswith("C") for char in summary):
        raise DocumentOutputViolation("Summary contains control characters.")
    if type(category) is not str or category not in ALLOWED_CATEGORIES:
        raise DocumentOutputViolation("Document category is not allowed.")
    if type(folder) is not str or folder not in ALLOWED_DESTINATIONS:
        raise DocumentOutputViolation("Suggested folder is not allowed.")
    if (
        type(filename) is not str
        or not 1 <= len(filename) <= MAX_SUGGESTED_NAME_CHARS
        or filename in {".", ".."}
        or filename.startswith(".")
        or any(char in filename for char in "/\\:")
        or any(unicodedata.category(char).startswith("C") for char in filename)
        or filename.rsplit(".", 1)[-1].casefold() != extension
    ):
        raise DocumentOutputViolation("Suggested filename must be a safe basename with its original extension.")
    return DocumentProposal(summary.strip(), category, filename, folder)
