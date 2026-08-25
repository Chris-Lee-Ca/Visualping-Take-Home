"""Content classification and extraction helpers: finding passwords in a
blob of bytes, and finding embedded resource references in JS/CSS/HTML text.

Pure functions - no crawler state.
"""

from .config import (
    PASSWORD_RE,
    JS_CSS_URL_RE,
    HTML_ATTR_URL_RE,
    META_TAG_RE,
    META_REFRESH_URL_RE,
    DECOY_PASSWORD,
    BARE_HEX_RE,
    JS_CHARCODE_ARRAY_RE,
)


def find_passwords(data: bytes):
    """Return every genuine VISUALPING{...} match found in a blob of bytes.
    Excludes the documented worked-example decoy, which matches the same
    shape but is explicitly not one of the real passwords."""
    return [
        m.group(0).decode()
        for m in PASSWORD_RE.finditer(data)
        if m.group(0) != DECOY_PASSWORD
    ]


def find_charcode_passwords(data: bytes):
    """Find JS numeric-array literals (the shape used by
    String.fromCharCode.apply(null, [...]) to assemble a string at runtime
    instead of writing it as a literal), decode each as character codes, and
    return any decoded VISUALPING{...} matches."""
    found = []
    for match in JS_CHARCODE_ARRAY_RE.finditer(data):
        try:
            codes = [int(x) for x in match.group(0).strip(b"[]").split(b",")]
            decoded = "".join(chr(c) for c in codes if 0 <= c <= 0x10FFFF).encode()
        except (ValueError, OverflowError):
            continue
        found.extend(find_passwords(decoded))
    return found


def wrap_bare_hex_candidate(value: bytes):
    """If `value` is exactly a bare 16-hex-char string with no
    VISUALPING{} wrapper, return the wrapped candidate bytes (still run
    through find_passwords by the caller); otherwise return None."""
    stripped = value.strip()
    if BARE_HEX_RE.match(stripped):
        return b"VISUALPING{" + stripped + b"}"
    return None


def find_xmp_iptc_blob(raw: bytes):
    """Return the XMP packet or Photoshop APP13/IPTC segment bytes from an
    image's raw bytes, if present - a metadata channel entirely separate
    from EXIF/PNG-text that Pillow's getexif()/img.info never surface, so
    it needs its own raw-byte search. Returns None if neither is found."""
    xmp_marker = b"http://ns.adobe.com/xap/1.0/\x00"
    idx = raw.find(xmp_marker)
    if idx != -1:
        start = idx + len(xmp_marker)
        end = raw.find(b"<?xpacket end", start)
        if end != -1:
            end += 32
        else:
            end = start + 4096
        return raw[start:end]

    photoshop_marker = b"Photoshop 3.0\x00"
    idx = raw.find(photoshop_marker)
    if idx != -1:
        start = idx + len(photoshop_marker)
        return raw[start:start + 4096]

    return None


def decode_exif_user_comment(raw: bytes) -> bytes:
    """Decode an EXIF UserComment value (tag 37510): the first 8 bytes are a
    character-code designation (b"UNICODE\\x00", b"ASCII\\x00\\x00\\x00",
    b"JIS\\x00\\x00\\x00\\x00\\x00", or all-zero for undefined) followed by
    the comment text encoded accordingly. Returns plain text bytes suitable
    for regex scanning; falls back to the raw bytes if decoding fails."""
    if not isinstance(raw, bytes) or len(raw) < 8:
        return raw if isinstance(raw, bytes) else b""
    code, payload = raw[:8], raw[8:]
    try:
        if code.startswith(b"UNICODE"):
            return payload.decode("utf-16-le").encode()
        if code.startswith(b"ASCII"):
            return payload
    except UnicodeDecodeError:
        pass
    return raw


def find_js_css_references(text: str):
    """Pull candidate resource URLs out of a JS/CSS source string."""
    for match in JS_CSS_URL_RE.finditer(text):
        ref = match.group(1)
        if not ref.startswith("data:"):
            yield ref


def find_html_attribute_references(html: str):
    """Pull candidate resource URLs out of raw HTML attributes."""
    for match in HTML_ATTR_URL_RE.finditer(html):
        yield match.group(1)


def find_meta_refresh_references(html: str):
    """Pull the redirect target out of any <meta http-equiv="refresh"
    content="N;url=..."> tag - navigation a browser follows automatically
    that never shows up as an href/src attribute."""
    for tag_match in META_TAG_RE.finditer(html):
        tag = tag_match.group(0)
        if "refresh" not in tag.lower():
            continue
        url_match = META_REFRESH_URL_RE.search(tag)
        if url_match:
            yield url_match.group(1).strip()


def is_script_or_style(content_type: str, url: str) -> bool:
    return (
        "javascript" in content_type
        or "css" in content_type
        or url.endswith(".js")
        or url.endswith(".css")
    )


def is_image(content_type: str) -> bool:
    return "image/" in content_type


def looks_like_html(status: int, content_type: str) -> bool:
    return status < 400 and ("html" in content_type or content_type == "")
