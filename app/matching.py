"""Find possible matches between factory assets and security advisories.

Matching is deliberately conservative:
- vendor names are compared after removing common legal suffixes;
- every word of the asset product name must appear in the advisory text;
- firmware is only a note, never an automatic match condition.

A result is always a "possible" match until a person confirms it.
"""

import re
import unicodedata

_LEGAL_SUFFIXES = {
    "ag", "bv", "co", "company", "corp", "corporation", "gmbh", "inc",
    "incorporated", "kg", "kk", "limited", "llc", "ltd", "nv", "ohg",
    "plc", "pty", "sa", "sas", "se", "spa", "srl",
}

_GENERIC_PRODUCT_WORDS = {
    "a", "an", "and", "all", "device", "devices", "firmware", "for", "in",
    "of", "on", "product", "products", "series", "software", "system",
    "systems", "the", "to", "version", "versions", "with",
}


def normalize(text):
    """Lowercase text, remove accents, and keep only letters and numbers."""
    value = unicodedata.normalize("NFKD", str(text or ""))
    value = value.encode("ascii", "ignore").decode("ascii").lower()
    return " ".join(re.findall(r"[a-z0-9]+", value))


def vendor_tokens(text):
    """Return vendor words with a trailing legal suffix removed."""
    tokens = normalize(text).split()
    while len(tokens) > 1 and tokens[-1] in _LEGAL_SUFFIXES:
        tokens.pop()
    return tuple(tokens)


def product_tokens(text):
    """Return the meaningful words of an asset product name."""
    return {
        token for token in normalize(text).split()
        if token not in _GENERIC_PRODUCT_WORDS
    }


def _contains_sequence(haystack, needle):
    size = len(needle)
    if size == 0 or size > len(haystack):
        return False
    return any(haystack[i:i + size] == needle for i in range(len(haystack) - size + 1))


def vendors_match(asset_vendor, advisory_vendor):
    """Compare two vendor names after normalization."""
    left = vendor_tokens(asset_vendor)
    right = vendor_tokens(advisory_vendor)
    if not left or not right:
        return False
    if left == right:
        return True
    shorter, longer = sorted((left, right), key=len)
    return len(shorter) >= 2 and len(" ".join(shorter)) >= 4 and _contains_sequence(longer, shorter)


def _firmware_note(firmware, advisory_text):
    firmware = str(firmware or "").strip()
    if not firmware:
        return "No firmware version is stored for this device."
    raw_version = firmware.lower().lstrip("v")
    pattern = r"(?<![a-z0-9.])v?" + re.escape(raw_version) + r"(?![a-z0-9.])"
    if re.search(pattern, advisory_text.lower()):
        return (
            f"Firmware {firmware} appears in the advisory. "
            "Check the fixed version."
        )
    return (
        f"Firmware {firmware} is not named in the advisory. "
        "Check the affected version range."
    )


def prepare_advisories(advisories):
    """Pre-compute normalized advisory fields for faster matching."""
    prepared = []
    for advisory in advisories:
        text = " ".join(
            str(advisory.get(key) or "")
            for key in ("title", "product", "affected_products")
        )
        prepared.append({
            **advisory,
            "_vendor_tokens": vendor_tokens(advisory.get("vendor")),
            "_text": text,
            "_tokens": set(normalize(text).split()),
        })
    return prepared


def match_asset(asset, prepared_advisories):
    """Return all possible advisory matches for one asset."""
    asset_vendor = vendor_tokens(asset.get("vendor"))
    needed_product_words = product_tokens(asset.get("product"))
    if not asset_vendor or not needed_product_words:
        return []

    hits = []
    for advisory in prepared_advisories:
        if not vendors_match(
            asset.get("vendor"), advisory.get("vendor")
        ):
            continue
        if not needed_product_words.issubset(advisory["_tokens"]):
            continue
        hits.append({
            "asset_id": asset.get("asset_id"),
            "advisory_id": advisory.get("advisory_id"),
            "firmware_note": _firmware_note(
                asset.get("firmware"), advisory["_text"]
            ),
        })
    return hits
