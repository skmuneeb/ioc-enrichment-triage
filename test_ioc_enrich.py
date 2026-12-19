from ioc_enrich import classify, refang, verdict


def test_classify():
    assert classify("8.8.8.8") == "ip"
    assert classify("2001:db8::1") == "ip"
    assert classify("example.com") == "domain"
    assert classify("d41d8cd98f00b204e9800998ecf8427e") == "hash"
    assert classify("not an ioc") is None


def test_refang():
    assert refang("hxxp://evil[.]com") == "http://evil.com"


def test_verdict():
    assert verdict({"vt_malicious": 10})[0] == "malicious"
    assert verdict({"abuse_score": 30})[0] == "suspicious"
    assert verdict({"vt_found": False})[0] == "unknown"
    assert verdict({"vt_found": True, "vt_malicious": 0})[0] == "clean"
