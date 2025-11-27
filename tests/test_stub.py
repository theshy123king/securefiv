from securefiv.hash_engine import HashEngine


def test_hash_engine_sha256():
    engine = HashEngine()
    digest = engine.digest(b"test")
    assert len(digest) == 64

