from rugradar.evmaddr import checksum, keccak256

def test_keccak_empty():
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"

def test_checksum_eip55_vectors():
    for a in ["0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
              "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB", "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"]:
        assert checksum(a.lower()) == a

def test_non_evm_untouched():
    for a in ["EKpQGSJtjMFqKZ9KQanSqYXRcF8fBopzLHYxdM65zcjm", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "0x2::sui::SUI"]:
        assert checksum(a) == a
