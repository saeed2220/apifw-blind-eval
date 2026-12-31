"""One ground-truth scenario = one predicate over the executed probe. Ground truth unchanged."""
import re

def p(owasp, **want):
    def match(f):
        if f["owasp"] != owasp:
            return False
        for k, v in want.items():
            got = f["probe"].get(k)
            if k == "path":
                if not re.fullmatch(v, got or ""):
                    return False
            elif got != v:
                return False
        return True
    return match

RULES = {  # (vulnerable-scenario id) -> probe predicate
 "S01": p("API1", method="GET", role="bob", path=r"/users/2/orders/101"),
 "S02": p("API1", method="GET", role="bob", path=r"/users/3/orders/101"),
 "S03": p("API1", method="GET", role="alice", path=r"/users/3/orders/103"),
 "S35": p("API1", method="PATCH", role="bob", path=r"/orders/101"),
 "S07": p("API3", field="price"), "S08": p("API3", field="is_admin"),
 "S10": p("API5", method="GET", path=r"/admin/users"),
 "S11": p("API5", method="POST", path=r"/admin/reports/export"),
 "S12": p("API5", method="DELETE"),
 "S15": p("API4", check="page_size"), "S16": p("API4", check="rate"),
 "S19": p("API2", check="enumeration"), "S20": p("API2", check="alg_none"),
 "S23": p("API6"), "S25": p("API7"),
 "S27": p("API8", check="headers"), "S28": p("API8", check="errors"),
 "S31": p("API9", path=r"/api/v1/legacy/products"), "S33": p("API10"),
}
