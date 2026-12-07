def squash(text):
    """Collapse runs of whitespace to single spaces."""
    return " ".join(text.split())


def head_token(text):
    """Return the first whitespace token."""
    parts = text.split()
    return parts[0] if parts else ""
