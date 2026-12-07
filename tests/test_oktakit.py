from src.oktakit import squash
from tests.context import collect


def test_squash():
    assert squash(" a  b\tc ") == "a b c"


def test_collect():
    assert collect() is True
