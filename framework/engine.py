"""Orchestration, verification and reporting."""
import json
from fnmatch import fnmatchcase
from pathlib import Path
from types import SimpleNamespace

import httpx

from .context import ContextEngine
from .spec_parser import Spec, SemanticEngine
from .modules.generic import MODULES


def exclude_side_effects(endpoints, patterns):
    """Design rule: never call an operation the analyst lists in `exclude_paths`
    (shell-style patterns). OpenAPI has no standard side-effect marker and a GET
    may still change state, so this cannot be inferred reliably from the spec."""
    hit = lambda e: any(fnmatchcase(e.path, p) for p in patterns)
    return [e for e in endpoints if not hit(e)], sorted({e.path for e in endpoints if hit(e)})


class VerificationEngine:
    """A candidate survives only if its signal reproduces and its control passes."""

    def __init__(self, repeats=2):
        self.repeats = repeats

    def verify(self, f):
        if not all(f.signal() for _ in range(self.repeats)):
            return False, "not reproducible"
        if f.confirm is not None and not f.confirm():
            return False, "control failed"
        f.confidence = "confirmed" if f.confirm else "reproduced"
        return True, ""


class FrameworkEngine:
    def __init__(self, base_url, context_path, out_dir, ablation=None):
        self.client = httpx.Client(base_url=base_url, timeout=5.0)
        self.ctx = ContextEngine.load(context_path, self.client, enabled=ablation != "no_context")
        self.base, self.out, self.ablation = base_url, Path(out_dir), ablation

    def run(self):
        eps = Spec(self.client.get(self.ctx.get("spec_path", "/openapi.json")).json()).endpoints()
        eps, skipped = exclude_side_effects(eps, self.ctx.get("exclude_paths", []))
        sem = SemanticEngine(eps, enabled=self.ablation != "no_semantic")
        self.ctx.authenticate()
        env = SimpleNamespace(client=self.client, ctx=self.ctx, sem=sem, eps=eps, cache={}, exhausted=set())
        findings, rejected, errors = [], [], []
        for cls in MODULES:
            mod = cls(env)
            try:
                # verify each candidate before the generator moves on
                for f in mod.candidates():
                    if f is None:
                        continue
                    if self.ablation == "no_verify":
                        findings.append(f)
                        continue
                    keep, why = VerificationEngine().verify(f)
                    (findings if keep else rejected).append(f)
                    if not keep:
                        f.confidence = why
            except Exception as e:
                errors.append(f"{cls.__name__}: {type(e).__name__}: {e}")
        row = lambda f: {"owasp": f.owasp, "title": f.title, "probe": f.probe, "confidence": f.confidence}
        report = {"ablation": self.ablation or "full", "endpoints_in_spec": len(eps) + len(skipped), "excluded_paths": skipped,
                  "findings": [row(f) for f in findings], "rejected": [row(f) for f in rejected],
                  "module_errors": errors, "budget_exhausted": sorted(env.exhausted)}
        self.out.mkdir(parents=True, exist_ok=True)
        (self.out / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False))
        self.client.close()
        return report
