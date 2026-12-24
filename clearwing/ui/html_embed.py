"""Safe embedding of untrusted data in generated HTML pages."""

import json


def json_for_script(value: object) -> str:
    """Serialize JSON so that no value can end the ``<script>`` element it sits in.

    The HTML parser looks for ``</script`` and ``<!--`` before any JavaScript
    or JSON parsing happens, so ``<``, ``>`` and ``&`` are written as JSON
    unicode escapes. U+2028 and U+2029 are line terminators in older
    JavaScript engines and are escaped for the same reason. ``JSON.parse``
    turns every escape back into the original character.
    """
    return (
        json.dumps(value)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
