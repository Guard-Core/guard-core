"""The one spec version every corpus generator stamps.

It moves only when the specified behavior or the corpus contract changes, never
on a patch release: every port's drift test refuses a corpus whose spec_version
differs from the one it implements, so tying it to the package version would
break every port's pin on each patch. The engine release a corpus came from is
the separate engine_version stamp.
"""

SPEC_VERSION = "5.0.0"
