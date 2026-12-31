import sys; from pathlib import Path; sys.path.insert(0, str(Path(__file__).parents[1]))
from framework.engine import exclude_side_effects
from framework.spec_parser import Endpoint

def test_excluded_paths_are_never_candidates():
    eps = [Endpoint("get", p, [], {}, False) for p in ("/createdb", "/books/v1", "/ops/reset-db")]
    kept, skipped = exclude_side_effects(eps, ["/createdb", "/ops/*"])
    assert [e.path for e in kept] == ["/books/v1"]
    assert skipped == ["/createdb", "/ops/reset-db"]

def test_no_patterns_keeps_everything():
    eps = [Endpoint("get", "/a", [], {}, False)]
    assert exclude_side_effects(eps, []) == (eps, [])
