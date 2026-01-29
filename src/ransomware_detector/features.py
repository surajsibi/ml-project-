"""
Ransomware Early Behavior Detector - Feature Extraction.
Telemetry: file system events, entropy, canary hits, directory traversal.
"""
import math
import numpy as np


def entropy(data: bytes) -> float:
    """Shannon entropy of byte sequence. Encrypted data ~8.0."""
    if not data:
        return 0.0
    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    n = len(data)
    ent = 0
    for count in freq.values():
        p = count / n
        ent -= p * math.log2(p)
    return ent


def extract_behavior_features_from_events(events: list) -> np.ndarray:
    """
    Convert a list of behavioral events into a feature vector.
    Each event: dict with keys like: type (create|delete|rename|modify), path, extension,
    entropy (optional), is_canary (optional), timestamp (optional).
    """
    if not events:
        return _zero_features()

    # Time window: last N seconds (e.g. 5)
    # Counts
    creates = sum(1 for e in events if e.get("type") == "create")
    deletes = sum(1 for e in events if e.get("type") == "delete")
    renames = sum(1 for e in events if e.get("type") == "rename")
    modifies = sum(1 for e in events if e.get("type") == "modify")

    # Extension changes (e.g. .docx -> .locked)
    ext_changes = sum(1 for e in events if e.get("type") == "rename" and e.get("extension_changed"))
    same_ext_renames = sum(1 for e in events if e.get("type") == "rename" and not e.get("extension_changed"))

    # High-entropy files (encryption indicator)
    entropies = [e.get("entropy") for e in events if e.get("entropy") is not None]
    max_entropy = max(entropies) if entropies else 0
    high_entropy_count = sum(1 for e in entropies if e >= 7.5)  # ~8.0 = encrypted

    # Canary (bait) file touched
    canary_hit = 1 if any(e.get("is_canary") for e in events) else 0

    # Directory traversal: unique directories touched
    dirs_touched = len(set((e.get("path") or "/").rsplit("/", 1)[0] for e in events if e.get("path")))

    # Rate: events per "second" (if timestamps available)
    timestamps = [e.get("timestamp") for e in events if e.get("timestamp") is not None]
    if len(timestamps) >= 2:
        duration = max(timestamps) - min(timestamps)
        rate = len(events) / (duration + 1e-6)
    else:
        rate = len(events)

    # Unique extensions modified (ransomware often targets many types)
    extensions = set()
    for e in events:
        ext = e.get("extension") or e.get("path", "").split(".")[-1]
        if ext:
            extensions.add(ext.lower())
    num_extensions = len(extensions)

    features = [
        creates,
        deletes,
        renames,
        modifies,
        ext_changes,
        same_ext_renames,
        max_entropy,
        high_entropy_count,
        canary_hit,
        dirs_touched,
        rate,
        num_extensions,
        len(events),
    ]
    return np.array(features, dtype=np.float64)


def extract_behavior_features(
    num_creates: int = 0,
    num_deletes: int = 0,
    num_renames: int = 0,
    num_modifies: int = 0,
    ext_changes: int = 0,
    same_ext_renames: int = 0,
    max_entropy: float = 0,
    high_entropy_count: int = 0,
    canary_hit: int = 0,
    dirs_touched: int = 0,
    event_rate: float = 0,
    num_extensions: int = 0,
    total_events: int = 0,
) -> np.ndarray:
    """Build feature vector from scalar stats (e.g. from CSV row)."""
    return np.array([
        num_creates, num_deletes, num_renames, num_modifies,
        ext_changes, same_ext_renames,
        max_entropy, high_entropy_count, canary_hit,
        dirs_touched, event_rate, num_extensions, total_events,
    ], dtype=np.float64)


def _zero_features():
    return np.zeros(13, dtype=np.float64)


def get_feature_names():
    return [
        "creates", "deletes", "renames", "modifies",
        "ext_changes", "same_ext_renames",
        "max_entropy", "high_entropy_count", "canary_hit",
        "dirs_touched", "event_rate", "num_extensions", "total_events",
    ]
