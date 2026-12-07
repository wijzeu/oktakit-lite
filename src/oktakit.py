def squash(text):
    """Collapse runs of whitespace to single spaces."""
    return " ".join(text.split())


def normalize(text):
    return squash(text)
