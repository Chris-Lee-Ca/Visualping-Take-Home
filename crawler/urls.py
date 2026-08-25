"""URL resolution/classification helpers.

Pure functions with no crawler state and no dependency on config, so they
stay trivially testable on their own.
"""

from urllib.parse import urljoin, urlparse, urldefrag


def same_origin(url_a, url_b):
    a, b = urlparse(url_a), urlparse(url_b)
    return (a.scheme, a.netloc) == (b.scheme, b.netloc)


def normalize_url(url, base):
    """Resolve `url` against `base` and strip any #fragment."""
    try:
        joined = urljoin(base, url)
    except ValueError:
        return None
    joined, _fragment = urldefrag(joined)
    return joined


def path_of(url):
    """The path component alone, e.g. for grouping URLs that only differ
    by query string (?page=N, ?utm_source=..., etc.)."""
    return urlparse(url).path
