from securefiv.hash_engine import HashEngine


def test_sha256_digest_matches_known_value():
    engine = HashEngine()
    digest = engine.digest(b"abc")
    assert digest == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_sha256_digest_streaming(tmp_path):
    engine = HashEngine()
    path = tmp_path / "blob.bin"
    data = b"a" * 100_000  # larger than default chunk to exercise streaming
    path.write_bytes(data)
    digest = engine.digest(path)
    assert digest == HashEngine().digest(data)
