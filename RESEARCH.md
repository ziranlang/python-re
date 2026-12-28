# Python regular expression match positions

The BSD-3-Clause `ziran/text` C99 regex engine reports UTF-8 byte offsets.
CPython 3.13.5 `re` uses code point indices for `pos`, `endpos` and group
spans. ZX strings use UTF-16 storage. The adapter keeps the public positions
in code points and uses `ziran/python`'s `py_string_point` to slice the
original string when its storage length differs. Searches share the adapter's
byte position conversions. Empty matches advance one full encoded character.
The engine and runtime have no new Python policy or dependencies.

The reference comparison uses the installed CPython 3.13.5 `re` module
(PSF License Version 2). No CPython source was incorporated. This change
addresses capture extraction and search bounds. It does not give the byte
engine Unicode character semantics for every pattern operator or implement
retrying a nonempty alternative at the same offset after an empty match.

`PatternError` counts newlines before the search bound, then reports a
one-based column relative to the last newline. The same `py_string_point`
iterator handles text errors, including astral characters. Byte patterns
use the original bytes without decoding. Negative bounds use Python's
slice convention for the search and the supplied position for the column.
CPython 3.13.5 supplied the reference results for both representations.
