"""Authenticated, bounded metadata protocol for conversational file organization (v0.11 Phase 2).

Security invariants:
- Zero filesystem I/O, zero network I/O, zero PyObjC dependency.
- Never accepts raw document contents, security-scoped bookmarks, or shell commands.
- Natural-language paths never grant filesystem authorization.
- LLM-generated text can NEVER authorize or trigger file operations.
- Ephemeral per-session 256-bit HMAC-SHA256 authentication with monotonic sequence
  numbers and nonce replay protection.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import json
import re
import secrets
import unicodedata


PROTOCOL_VERSION = "cursorkitty-org-v1"
MAX_IPC_BYTES = 32 * 1024
MAX_PROPOSALS = 64
ALLOWED_EXTENSIONS = frozenset({"txt", "csv", "json"})
ALLOWED_CATEGORIES = frozenset({
    "Academic", "Finance", "Travel", "Work", "Personal", "Other", "Needs review", "Needs security review",
})
ALLOWED_FOLDERS = frozenset({
    "Study / Research", "Finance", "Travel", "Career", "Work", "Personal", "Other", "Needs review",
})
FORBIDDEN_KEYS = frozenset({
    "document_text", "document_content", "content", "contents", "raw_bytes",
    "bookmark_data", "bookmark", "command", "shell", "script", "exec",
})
EXPECTED_ITEM_KEYS = frozenset({
    "id", "original_filename", "suggested_filename", "source_path",
    "destination_folder", "category", "status", "reason", "security_blocked", "needs_review",
})
ALLOWED_STATUSES = frozenset({"Ready", "Needs review", "Blocked", "completed", "skipped", "failed", "Undone"})

_INTENT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("undo", re.compile(r"\bundo(?:\s+the)?\s+last\s+(?:op|operation|batch|change|move|rename)\b|\bundo\b")),
    ("organize", re.compile(r"\borgani[sz]e\s+(?:my\s+|these\s+)?files?\b|\bsort\s+(?:my\s+|these\s+)?files?\b|\barrange\s+(?:my\s+|these\s+)?files?\b")),
    ("analyze", re.compile(r"\banaly[sz]e\s+(?:this|the|my)?\s*folder\b|\bscan\s+(?:this|the|my)?\s*folder\b|\bcheck\s+(?:this|the|my)?\s*folder\b")),
    ("suggest_names", re.compile(r"\bsuggest\s+(?:better\s+)?(?:file\s*names?|names?)\b|\brename\s+suggestions?\b")),
    ("preview", re.compile(r"\bshow\s+(?:me\s+)?what\s+you\s+(?:would|'d)\s+change\b|\bpreview\s+changes?\b|\bproposed\s+changes?\b")),
    ("rename", re.compile(r"\brename\s+(?:this|the|my|these)\s+files?\b")),
    ("move", re.compile(r"\bmove\s+(?:this|the|my|these)\s+files?\b")),
]

_PATH_REF_RE = re.compile(r"(?:^|\s)(?:/[A-Za-z0-9._-]+|~/[A-Za-z0-9._-]+|file://)")


def detect_organizer_intent(text: str) -> str | None:
    """Deterministic intent router. Never delegates authorization to LLM output."""
    if not isinstance(text, str) or not text.strip() or len(text) > 512:
        return None
    norm = " ".join(unicodedata.normalize("NFKC", text).casefold().split()).rstrip("?.!")
    for intent_name, pattern in _INTENT_PATTERNS:
        if pattern.search(norm):
            return intent_name
    return None


def contains_untrusted_path_reference(text: str) -> bool:
    """Return True if user text mentions a filesystem path (never treated as authorization)."""
    if not isinstance(text, str):
        return False
    return bool(_PATH_REF_RE.search(text))


def _canonical_json_bytes(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class OrganizerSessionAuth:
    """Per-session HMAC-SHA256 authentication with replay and sequence protection."""

    def __init__(self, key: bytes | None = None):
        raw_key = key if key is not None else secrets.token_bytes(32)
        if not isinstance(raw_key, bytes) or len(raw_key) < 32:
            raise ValueError("Session authentication key must be at least 32 bytes.")
        self._key = raw_key
        self._out_seq = 0
        self._last_in_seq = 0
        self._seen_nonces: set[str] = set()

    @staticmethod
    def _reject_forbidden_keys(obj) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(k, str) and k.casefold() in FORBIDDEN_KEYS:
                    raise ValueError(f"Forbidden field rejected on IPC boundary: {k}")
                OrganizerSessionAuth._reject_forbidden_keys(v)
        elif isinstance(obj, list):
            for item in obj:
                OrganizerSessionAuth._reject_forbidden_keys(item)

    def sign_message(self, payload: dict) -> dict:
        if not isinstance(payload, dict):
            raise ValueError("IPC payload must be a JSON object.")
        self._reject_forbidden_keys(payload)
        self._out_seq += 1
        body = {
            "protocol": PROTOCOL_VERSION,
            "seq": self._out_seq,
            "nonce": secrets.token_hex(16),
            "payload": payload,
        }
        raw = _canonical_json_bytes(body)
        if len(raw) > MAX_IPC_BYTES:
            raise ValueError("IPC message exceeds 32 KiB bound.")
        sig = hmac.new(self._key, raw, hashlib.sha256).hexdigest()
        return {"body": body, "hmac_sha256": sig}

    def verify_message(self, envelope: dict) -> dict:
        if not isinstance(envelope, dict) or set(envelope.keys()) != {"body", "hmac_sha256"}:
            raise ValueError("Invalid IPC envelope structure.")
        body = envelope["body"]
        provided_sig = envelope["hmac_sha256"]
        if not isinstance(body, dict) or not isinstance(provided_sig, str):
            raise ValueError("Invalid IPC envelope field types.")
        if set(body.keys()) != {"protocol", "seq", "nonce", "payload"}:
            raise ValueError("Invalid IPC body structure.")
        if body["protocol"] != PROTOCOL_VERSION:
            raise ValueError("Unsupported IPC protocol version.")
        raw = _canonical_json_bytes(body)
        if len(raw) > MAX_IPC_BYTES:
            raise ValueError("IPC message exceeds 32 KiB bound.")
        expected_sig = hmac.new(self._key, raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_sig, provided_sig):
            raise ValueError("IPC authentication failed (HMAC mismatch).")
        seq = body["seq"]
        nonce = body["nonce"]
        if type(seq) is not int or seq <= self._last_in_seq:
            raise ValueError("IPC sequence replay or out-of-order message rejected.")
        if not isinstance(nonce, str) or len(nonce) < 16 or nonce in self._seen_nonces:
            raise ValueError("IPC nonce replay or invalid nonce rejected.")
        payload = body["payload"]
        if not isinstance(payload, dict):
            raise ValueError("IPC payload must be a JSON object.")
        self._reject_forbidden_keys(payload)
        self._last_in_seq = seq
        self._seen_nonces.add(nonce)
        return payload


def _is_safe_filename(name: str) -> bool:
    if not isinstance(name, str) or not 1 <= len(name) <= 120:
        return False
    if name.startswith(".") or name in (".", ".."):
        return False
    if any(ch in name for ch in "/\\:"):
        return False
    return not any(unicodedata.category(ch).startswith("C") for ch in name)


def validate_proposal_response(payload: dict) -> list[dict]:
    """Validate structured Organizer metadata response (never contains raw file contents)."""
    if not isinstance(payload, dict) or "items" not in payload:
        raise ValueError("Organizer response missing 'items'.")
    OrganizerSessionAuth._reject_forbidden_keys(payload)
    items = payload["items"]
    if not isinstance(items, list) or len(items) > MAX_PROPOSALS:
        raise ValueError("Organizer response exceeds 64-item limit or is invalid.")
    validated = []
    for item in items:
        if not isinstance(item, dict) or set(item.keys()) != EXPECTED_ITEM_KEYS:
            raise ValueError("Proposal item has missing or unexpected fields.")
        if (type(item["security_blocked"]) is not bool or type(item["needs_review"]) is not bool):
            raise ValueError("Proposal boolean flags must be booleans.")
        orig = item["original_filename"]
        sug = item["suggested_filename"]
        src_path = item["source_path"]
        dest = item["destination_folder"]
        cat = item["category"]
        status = item["status"]
        reason = item["reason"]
        if not isinstance(src_path, str) or not src_path.startswith("/") or ".." in src_path.split("/"):
            raise ValueError("Unsafe source path in proposal.")
        if dest not in ALLOWED_FOLDERS or cat not in ALLOWED_CATEGORIES or status not in ALLOWED_STATUSES:
            raise ValueError("Proposal contains unapproved folder, category, or status.")
        if not isinstance(reason, str) or len(reason) > 300:
            raise ValueError("Proposal reason exceeds 300 characters.")
        if not item["security_blocked"]:
            if not _is_safe_filename(orig) or not _is_safe_filename(sug):
                raise ValueError("Unsafe filename in proposal.")
            orig_ext = orig.rsplit(".", 1)[-1].casefold() if "." in orig else ""
            sug_ext = sug.rsplit(".", 1)[-1].casefold() if "." in sug else ""
            if orig_ext not in ALLOWED_EXTENSIONS or orig_ext != sug_ext:
                raise ValueError("Proposal extension not allowed or changed.")
        validated.append(dict(item))
    return validated


@dataclass
class ConversationalProposal:
    item_id: str
    original_filename: str
    suggested_filename: str
    source_path: str
    destination_folder: str
    category: str
    status: str
    reason: str
    security_blocked: bool
    needs_review: bool
    move_approved: bool = False
    rename_approved: bool = False


@dataclass
class ConversationalOrgSession:
    """In-memory conversational review state. Never touches the filesystem."""

    proposals: list[ConversationalProposal] = field(default_factory=list)
    awaiting_confirmation: bool = False

    def load_response(self, payload: dict) -> str:
        items = validate_proposal_response(payload)
        self.proposals = [
            ConversationalProposal(
                item_id=d["id"],
                original_filename=d["original_filename"],
                suggested_filename=d["suggested_filename"],
                source_path=d["source_path"],
                destination_folder=d["destination_folder"],
                category=d["category"],
                status=d["status"],
                reason=d["reason"],
                security_blocked=d["security_blocked"],
                needs_review=d["needs_review"],
            )
            for d in items
        ]
        self.awaiting_confirmation = False
        return self.format_summary()

    def clear(self) -> None:
        self.proposals.clear()
        self.awaiting_confirmation = False

    def _find(self, item_id: str) -> ConversationalProposal:
        for p in self.proposals:
            if p.item_id == item_id:
                return p
        raise KeyError(f"Unknown proposal ID: {item_id}")

    def edit_proposal(self, item_id: str, new_filename: str, new_destination: str) -> None:
        p = self._find(item_id)
        if p.security_blocked:
            raise ValueError("Blocked files cannot be edited or approved.")
        if not _is_safe_filename(new_filename):
            raise ValueError("Unsafe filename rejected.")
        orig_ext = p.original_filename.rsplit(".", 1)[-1].casefold() if "." in p.original_filename else ""
        new_ext = new_filename.rsplit(".", 1)[-1].casefold() if "." in new_filename else ""
        if orig_ext not in ALLOWED_EXTENSIONS or orig_ext != new_ext:
            raise ValueError("Filename extension must be preserved (TXT/CSV/JSON).")
        if new_destination not in ALLOWED_FOLDERS:
            raise ValueError("Destination must be an approved category folder.")
        if new_filename != p.suggested_filename or new_filename == p.original_filename:
            p.rename_approved = False
        if new_destination != p.destination_folder or new_destination == "Needs review":
            p.move_approved = False
        p.suggested_filename = new_filename
        p.destination_folder = new_destination
        p.needs_review = (new_destination == "Needs review")
        p.status = "Needs review" if p.needs_review else "Ready"
        self.awaiting_confirmation = False

    def set_approval(self, item_id: str, move: bool | None = None, rename: bool | None = None) -> None:
        p = self._find(item_id)
        if p.security_blocked:
            raise ValueError("Blocked files cannot be approved.")
        if move is not None:
            if move and p.destination_folder == "Needs review":
                raise ValueError("Cannot move a file to 'Needs review'.")
            p.move_approved = bool(move)
        if rename is not None:
            if rename and p.suggested_filename == p.original_filename:
                raise ValueError("Rename is a no-op when filename is unchanged.")
            p.rename_approved = bool(rename)
        self.awaiting_confirmation = False

    def approved_operations(self, workspace_root: str) -> list[dict]:
        root = workspace_root.rstrip("/")
        ops = []
        for p in self.proposals:
            if p.security_blocked or (not p.move_approved and not p.rename_approved):
                continue
            final_name = p.suggested_filename if p.rename_approved else p.original_filename
            if p.move_approved:
                dest_dir = f"{root}/{p.destination_folder}"
            else:
                dest_dir = p.source_path.rsplit("/", 1)[0]
            ops.append({
                "id": p.item_id,
                "source_path": p.source_path,
                "destination_path": f"{dest_dir}/{final_name}",
                "move": p.move_approved,
                "rename": p.rename_approved,
            })
        return ops

    def format_summary(self) -> str:
        ready = sum(1 for p in self.proposals if not p.security_blocked and not p.needs_review)
        review = sum(1 for p in self.proposals if not p.security_blocked and p.needs_review)
        blocked = sum(1 for p in self.proposals if p.security_blocked)
        lines = [f"Analyzed {len(self.proposals)} file(s): {ready} ready, {review} needs review, {blocked} blocked."]
        for p in self.proposals:
            lines.append(
                f"- [{p.status}] {p.original_filename} -> {p.destination_folder}/{p.suggested_filename} ({p.reason})"
            )
        return "\n".join(lines)

    def format_confirmation(self, workspace_root: str) -> str:
        ops = self.approved_operations(workspace_root)
        if not ops:
            return "No approved operations to execute."
        self.awaiting_confirmation = True
        lines = [f"Confirm {len(ops)} approved operation(s) (atomic, no-overwrite, nothing deleted):"]
        for op in ops:
            kind = "move+rename" if (op["move"] and op["rename"]) else ("move only" if op["move"] else "rename only")
            lines.append(f"• {op['source_path']}\n  -> {op['destination_path']} ({kind})")
        return "\n".join(lines)
