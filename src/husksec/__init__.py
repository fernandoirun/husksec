"""husksec (CSI::nano) - a tiny, scope-enforced security layer over the husk kernel.

Legitimate use only: authorized targets, legal practice ranges (public CTFs,
labs, your own systems), and responsible disclosure. The authorization boundary
is :class:`husksec.scope.Scope`: the network tools act only on targets it allows
and the generic shell refuses the hosts it excludes.
"""
from .scope import Scope, ScopeError, normalize_target, matches

__version__ = "0.1.0"
__all__ = ["Scope", "ScopeError", "normalize_target", "matches", "__version__"]
