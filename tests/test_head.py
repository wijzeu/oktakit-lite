from src.oktakit import head_token


def test_head_token():
    assert head_token("alpha beta") == "alpha"
