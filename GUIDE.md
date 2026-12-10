# Reading declared permissions

A header and an iframe attribute have different grammars. Pick the parser for
the input you have, not the format you want to produce.

    >>> from permspolicy import build, parse, parse_allow
    >>> policy = parse("camera=(), fullscreen=*")
    >>> policy["camera"].disabled
    True
    >>> policy["fullscreen"].wildcard
    True
    >>> build(parse_allow("camera 'none'"))
    'camera=()'

A missing key is not a disabled declaration. This library does not calculate
the browser's effective policy across ancestor frames, user preferences and
feature defaults.

    >>> "microphone" in policy
    False

Strict mode distinguishes a malformed field from a valid empty policy. For
syntax errors the exception provides an offset; do not parse its message.

    >>> from permspolicy import PermissionsPolicyError
    >>> try:
    ...     parse("camera=(", strict=True)
    ... except PermissionsPolicyError as exc:
    ...     print(isinstance(exc.offset, int))
    True

Use the feature sets as a catalogue snapshot, not as browser capability tests:

    >>> from permspolicy import (KNOWN_FEATURES, STANDARDIZED_FEATURES,
    ...     EXPERIMENTAL_FEATURES, PROPOSED_FEATURES, RETIRED_FEATURES)
    >>> KNOWN_FEATURES == (STANDARDIZED_FEATURES | EXPERIMENTAL_FEATURES |
    ...                   PROPOSED_FEATURES)
    True
    >>> KNOWN_FEATURES.isdisjoint(RETIRED_FEATURES)
    True
