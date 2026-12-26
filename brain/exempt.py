"""A fingerprint of what a request carried, so an operator can say "this pattern is normal" about one request.

The dashboard's false-positive button needs a way to name a request that is stable (the same ordinary search typed
again gives the same name) and safe (it never names an IP, and never includes a password). The Gate computes this
fingerprint whenever the Brain flags a request, writes it to the attack log, and later asks Redis whether it has
been exempted. The dashboard never computes it: it only copies the value from the log row an operator clicked.

What goes into it:
* the method and the path *template* (``/api/Products/{n}``)
* every field of the path (an id is a field), the query and the body, as the profile reads them
  (``brain.profile.fields_of``), each as its location, its name and its decoded, lower-cased value
* **not** any field whose name says it is a secret (a password is not part of what makes a request unusual, and
  must not be hashed into something kept for days)

So an exemption covers exactly this endpoint with exactly these values. Change the search words, or add a second
parameter, and it is a different fingerprint. That is deliberately narrow: a wide exemption is an attack surface.
"""

import hashlib
import json

from brain.eyes import normalise
from brain.profile import SECRET_NAME, fields_of

MAX_VALUE_CHARS = 500  # of each value; the models never look further either
DIGEST_CHARS = 32  # 128 bits: far beyond any accidental collision


def fingerprint(method: str, path: str, query: str, body: str) -> str | None:
    """The fingerprint of a request, or None if there is nothing to name (no fields, or only secrets)."""
    try:
        template, fields = fields_of(path, query, body)
    except ValueError:
        return None
    parts = sorted(
        (location, name, normalise(value[:MAX_VALUE_CHARS]))
        for location, name, value in fields
        if not SECRET_NAME.search(name)
    )
    if not parts:
        return None
    document = json.dumps([method.upper(), template, parts], ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(document.encode()).hexdigest()[:DIGEST_CHARS]
