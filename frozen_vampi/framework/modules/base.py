"""Base types. A module emits *candidate* findings from a cheap signal (usually a
status code); `confirm` holds the discriminating check used by the VerificationEngine."""
from dataclasses import dataclass, field

import httpx


@dataclass
class Finding:
    owasp: str
    title: str
    probe: dict                      # method, path, role, extra: used for scoring
    signal: callable = None          # re-executes the candidate signal -> bool
    confirm: callable = None         # discriminating control -> bool
    confidence: str = "unverified"


class Module:
    owasp = "API?"
    budget = 200                     # hard cap on requests per module

    def __init__(self, env):
        self.env, self.used = env, 0

    def req(self, method, path, user=None, **kw):
        if self.used >= self.budget:
            self.env.exhausted.add(self.owasp)
            return None
        self.used += 1
        headers = dict(kw.pop("headers", {}))
        if user is not None:
            headers.update(self.env.ctx.auth_headers(user))
        for attempt in (1, 2):   # a server may drop the kept-alive connection after a 500
            try:
                return self.env.client.request(method.upper(), path, headers=headers, **kw)
            except (httpx.RemoteProtocolError, httpx.ReadError, httpx.WriteError):
                if attempt == 1:
                    continue
            except Exception:
                pass
            return None

    def finding(self, title, method, path, signal, confirm=None, role=None, **extra):
        """Run the signal once; return a candidate only if it fires."""
        if not signal():
            return None
        return Finding(self.owasp, title, dict(method=method.upper(), path=path, role=role, **extra),
                       signal, confirm)

    def candidates(self):
        raise NotImplementedError


def ok(r):
    return r is not None and 200 <= r.status_code < 300


def body(r):
    try:
        return r.json()
    except Exception:
        return None


def walk(node):
    """Yield every dict nested in a JSON value."""
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from walk(v)
