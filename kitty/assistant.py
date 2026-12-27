"""Finite local intent routing and filename-only planning. No I/O."""
import re
import unicodedata
from dataclasses import dataclass

COMMANDS = {
    "hello": "status", "hi": "status", "hey kitty": "status",
    "how are you": "status", "how are you feeling": "status", "status": "status",
    "play": "play", "let's play": "play", "play with me": "play", "explore": "play",
    "rest": "pause", "rest here": "pause", "take a break": "pause",
    "follow me": "chase", "follow my cursor": "chase", "chase cursor": "chase",
    "calm down": "calm",
    "organize files": "organize", "organise files": "organize",
    "arrange files": "organize", "sort files": "organize",
    "shadow": "shadow", "shadow cat": "shadow", "switch to shadow": "shadow", "choose shadow": "shadow",
    "snow": "snow", "snow cat": "snow", "switch to snow": "snow", "choose snow": "snow",
    "switch cat": "toggle_cat", "change cat": "toggle_cat",
    "switch kitty": "toggle_cat", "change kitty": "toggle_cat",
    "help": "help", "what can you do": "help",
}
HELP = ('Try “How are you?”, “Play”, “Rest”, “Follow my cursor”, '
        '“Shadow”, “Snow”, “Switch cat”, “Calm down” or “Organize files”.')


def intent(text):
    if not isinstance(text, str) or len(text) > 150:
        return None
    clean = " ".join(unicodedata.normalize("NFKC", text).casefold().split()).rstrip("?.!")
    return COMMANDS.get(clean)


def status_text(character, energy, mood, bond, mode):
    name = "Snow" if character == "snow" else "Shadow" if character == "shadow" else "Kitty"
    feeling = (
        "I could use a nap." if energy < 30
        else "I’m feeling playful!" if energy >= 70 and mood >= 65
        else "I’m happy to keep you company."
    )
    activity = {
        "play": "Exploring",
        "pause": "Resting here",
        "chase": "Following your cursor",
    }.get(mode, "With you")
    return (
        f"{name}: {feeling}\n\nActivity: {activity}\n"
        f"Energy: {energy:.0f}/100\nHappiness: {mood:.0f}/100\nBond: {bond:.0f}/100"
    )


@dataclass(frozen=True)
class Suggestion:
    name: str
    folder: str
    reason: str


# Specific topic cues take priority over file type, but mixed cues need review.
TOPICS = {
    "Study / Research": {"assignment", "dissertation", "thesis", "lecture", "coursework", "research", "syllabus"},
    "Career": {"resume", "cv", "coverletter", "jobapplication", "portfolio"},
    "Finance": {"invoice", "receipt", "bankstatement", "tax", "payslip", "salary"},
    "Travel": {"itinerary", "boardingpass", "hotelbooking", "flightticket", "visa"},
}
TYPES = {
    "Documents": {"pdf", "doc", "docx", "odt", "rtf", "txt", "md", "pages"},
    "Spreadsheets": {"xls", "xlsx", "csv", "tsv", "ods", "numbers"},
    "Presentations": {"ppt", "pptx", "key", "odp"},
    "Images": {"png", "jpg", "jpeg", "webp", "heic", "gif", "tiff", "svg"},
    "Videos": {"mov", "mp4", "mkv", "avi", "m4v"},
    "Audio": {"mp3", "wav", "flac", "m4a", "aac"},
    "Archives": {"zip", "7z", "rar", "tar", "gz"},
    "Code": {"py", "r", "js", "ts", "html", "css", "ipynb", "json", "sql", "swift"},
}


def valid_name(name):
    if not isinstance(name, str) or not 1 <= len(name) <= 255 or name in (".", ".."):
        return False
    # Basenames only: never parse paths or attempt filesystem resolution.
    return (
        not any(c in name for c in "/\\:")
        and not name.startswith(".")
        and not any(unicodedata.category(c).startswith("C") for c in name)
    )


def merge_unique_basenames(existing_text: str, new_names, limit: int = 30) -> str:
    """Merge newly browsed or pasted basenames into newline-separated text without duplicates."""
    lines = [line.strip() for line in (existing_text or "").splitlines() if line.strip()]
    seen = set(lines)
    for raw in new_names:
        name = str(raw).strip()
        if not name:
            continue
        # Extract only basename if a path string was pasted from Finder (Cmd+Option+C).
        if "/" in name or "\\" in name:
            name = name.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
        if valid_name(name) and name not in seen and len(lines) < limit:
            lines.append(name)
            seen.add(name)
    return "\n".join(lines)


def suggest(name):
    if not valid_name(name):
        raise ValueError("Use ordinary filenames only, without paths or hidden names.")
    stem, sep, ext = name.rpartition(".")
    if not sep:
        stem, ext = name, ""
    seq = re.findall(r"[^\W_]+", unicodedata.normalize("NFKC", stem).casefold())
    words = set(seq)
    # Recognize phrases with separators, without matching arbitrary substrings.
    words.update(a + b for a, b in zip(seq, seq[1:]))
    matches = sorted(folder for folder, keys in TOPICS.items() if words & keys)
    if len(matches) == 1:
        return Suggestion(name, matches[0], "Filename topic; confirm meaning.")
    if len(matches) > 1:
        return Suggestion(name, "Needs review", "Multiple possible topics.")
    # Ambiguous scans or downloads should not be renamed or inferred from the name.
    generic = bool(re.fullmatch(
        r"(?:scan|document|untitled|download|file|img|dsc|screenshot|image|photo)[\s_.-]*\d*",
        stem.casefold(),
    ))
    if generic:
        return Suggestion(name, "Needs review", "Generic name; contents not checked.")
    for folder, extensions in TYPES.items():
        if ext.casefold() in extensions:
            return Suggestion(name, folder, "File extension only.")
    return Suggestion(name, "Needs review", "No reliable filename clue.")


def plan(text):
    if not isinstance(text, str) or len(text) > 8192:
        raise ValueError("Use at most 8,192 characters.")
    names = [line.strip() for line in text.split("\n") if line.strip()]
    if not names or len(names) > 30:
        raise ValueError("Enter 1–30 filenames, one per line.")
    if len(set(names)) != len(names):
        raise ValueError("Duplicate filenames: review the list first.")
    return tuple(suggest(n) for n in names)
