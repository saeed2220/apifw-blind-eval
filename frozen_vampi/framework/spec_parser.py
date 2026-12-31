"""OpenAPI analyzer and semantic engine (resource graph, parameter resolution)."""
import re
from dataclasses import dataclass


@dataclass
class Endpoint:
    method: str
    path: str
    params: list
    fields: dict          # request body properties
    security: bool

    @property
    def path_params(self):
        return re.findall(r"{(\w+)}", self.path)


class Spec:
    def __init__(self, doc):
        self.doc = doc

    def deref(self, node):
        while isinstance(node, dict) and "$ref" in node:
            cur = self.doc
            for part in node["$ref"].lstrip("#/").split("/"):
                cur = cur[part]
            node = cur
        return node

    def endpoints(self):
        out = []
        for path, item in self.doc.get("paths", {}).items():
            shared = item.get("parameters", [])
            for method, op in item.items():
                if method not in ("get", "post", "put", "patch", "delete"):
                    continue
                rb = self.deref(op.get("requestBody", {}))
                schema = self.deref(rb.get("content", {}).get("application/json", {}).get("schema", {}))
                out.append(Endpoint(method, path,
                                    [self.deref(p) for p in shared + op.get("parameters", [])],
                                    schema.get("properties", {}),
                                    bool(op.get("security", self.doc.get("security")))))
        return out


class SemanticEngine:
    """Derives resource relations from the specification; no target-specific paths."""

    def __init__(self, endpoints, enabled=True):
        self.eps, self.enabled = endpoints, enabled

    def object_endpoints(self, method):
        return [e for e in self.eps if e.method == method and e.path_params] if self.enabled else []

    def collections(self):
        return [e for e in self.eps if e.method == "get"] if self.enabled else []

    def privileged(self, markers):
        if not self.enabled:
            return []
        return [e for e in self.eps if any(m in e.path.lower() for m in markers)]

    def resource_names(self):
        if not self.enabled:
            return []
        names = []
        for e in self.eps:
            segs = [s for s in e.path.split("/") if s and "{" not in s and not re.fullmatch(r"v\d+|api", s)]
            if segs and segs[0] not in names:
                names.append(segs[0])
        return names

    @staticmethod
    def id_keys(param):
        """JSON keys that may carry the value of a path parameter."""
        base = re.sub(r"_?(id|uid|name|title)$", "", param, flags=re.I)
        return [param, f"{base}_{param}", "id"] if base != param else [param]
