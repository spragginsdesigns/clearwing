"""Build SQLite FTS5 MATCH expressions from free text."""


def literal_fts_query(text: str) -> str:
    """Quote each word of *text* so FTS5 searches for it instead of parsing it.

    Unquoted, ``CVE-2024-1234`` is a column filter and raises "no such column:
    2024". Quoted, it is a phrase that the tokenizer splits the same way it split
    the stored text. A row must contain every word, in any order.
    """
    # FTS5 reads the expression as a C string, so a NUL would cut it short.
    words = text.replace("\0", " ").split()
    if not words:
        return '""'  # Matches nothing; an empty expression is a syntax error.
    return " ".join('"' + word.replace('"', '""') + '"' for word in words)
