import sys; from pathlib import Path; sys.path.insert(0, str(Path(__file__).parents[1]))
from framework.engine import VerificationEngine
from framework.modules.base import Finding

def mk(signal, confirm=None):
    return Finding("API1", "t", {}, signal, confirm)

def test_drops_unreproducible():
    s = iter([True, False])
    assert not VerificationEngine().verify(mk(lambda: next(s)))[0]

def test_drops_failed_control():
    assert not VerificationEngine().verify(mk(lambda: True, lambda: False))[0]

def test_keeps_confirmed():
    assert VerificationEngine().verify(mk(lambda: True, lambda: True))[0]
