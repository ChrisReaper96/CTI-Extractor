from cti_extractor.ioc import extract_iocs, refang


def values(text, kind, **kw):
    return [i.value for i in extract_iocs(text, **kw) if i.type == kind]


def test_refang_common_styles():
    assert refang("hxxps://evil[.]com/a") == "https://evil.com/a"
    assert refang("evil[dot]com") == "evil.com"
    assert refang("bad (.) org") == "bad.org"
    assert refang("user[at]evil[.]com") == "user@evil.com"
    assert refang("hxxp[:]//1.2.3[.]4") == "http://1.2.3.4"


def test_urls_strip_trailing_punctuation():
    assert values("See (https://evil.com/x).", "url") == ["https://evil.com/x"]


def test_ipv4_bounds_and_versions():
    assert values("hit 8.8.8.8, not 999.1.1.1 or 1.2.3.4.5", "ipv4") == ["8.8.8.8"]


def test_ipv4_at_sentence_end():
    assert values("Connected to 8.8.4.4.", "ipv4") == ["8.8.4.4"]


def test_private_ips_flagged_and_filterable():
    iocs = extract_iocs("10.0.0.1 and 8.8.8.8")
    assert {i.value: i.private for i in iocs} == {"10.0.0.1": True, "8.8.8.8": False}
    assert values("10.0.0.1 and 8.8.8.8", "ipv4", include_private=False) == ["8.8.8.8"]


def test_ipv6():
    assert values("c2 at 2001:db8::1 at 12:30:45", "ipv6") == ["2001:db8::1"]


def test_domains_require_real_tld_and_skip_filenames():
    text = "evil-site.com, report.pdf, setup.exe, agenda.zip, e.g. this"
    assert values(text, "domain") == ["evil-site.com"]


def test_ambiguous_tld_kept_when_url_host():
    assert "malware.zip" in values("hxxps://malware[.]zip/payload", "domain")


def test_hashes_by_length():
    md5 = "d41d8cd98f00b204e9800998ecf8427e"
    sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    text = f"{md5.upper()} {sha1} {sha256}"
    assert values(text, "md5") == [md5]
    assert values(text, "sha1") == [sha1]
    assert values(text, "sha256") == [sha256]


def test_cve_normalised():
    assert values("cve-2021-44228 and CVE-2021-44228", "cve") == ["CVE-2021-44228"]


def test_counts_deduplicate():
    [ioc] = [i for i in extract_iocs("8.8.8.8 8.8.8.8 8.8.8.8") if i.type == "ipv4"]
    assert ioc.count == 3


def test_email():
    assert values("contact admin[at]evil[.]com", "email") == ["admin@evil.com"]
