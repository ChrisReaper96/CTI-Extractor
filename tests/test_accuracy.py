"""Regression tests for the Phase 0 accuracy fixes (each one found on real CISA advisories)."""

from cti_extractor import extract
from cti_extractor.attack_data import build_compact
from cti_extractor.evaluate import load_ground_truth, score
from cti_extractor.ioc import extract_iocs, is_benign_domain
from cti_extractor.ttp import extract_techniques, narrative_part


def iocs(text, **kw):
    return {(i.type, i.value): i for i in extract_iocs(text, **kw)}


# --- IOCs ---------------------------------------------------------------------

def test_version_numbers_are_not_ips():
    found = iocs('description = "Detects GRXBA version 1.1.3.0", see v2.0.1.4; C2 8.8.8.8')
    assert [v for k, v in found if k == "ipv4"] == ["8.8.8.8"]


def test_defanged_flag():
    found = iocs("C2 at evil[.]com")
    assert found[("domain", "evil.com")].defanged


def test_plain_links_are_references_in_a_defanging_report():
    text = "C2: evil[.]com. Source: https://some-blog.example.org/post and bad.net"
    kept = iocs(text)
    assert ("domain", "evil.com") in kept
    assert ("domain", "bad.net") not in kept and ("url", "https://some-blog.example.org/post") not in kept
    everything = iocs(text, include_references=True)
    assert everything[("domain", "bad.net")].reference


def test_no_defanging_means_plain_domains_are_kept():
    assert ("domain", "bad.net") in iocs("The actor used bad.net for C2")


def test_benign_list_matches_suffixes_and_subdomains():
    assert is_benign_domain("mail.cisa.dhs.gov")
    assert is_benign_domain("cyber.gov.au")
    assert is_benign_domain("news.sophos.com")
    assert not is_benign_domain("notsophos.com")
    assert not is_benign_domain("gov.evil.com")


def test_benign_emails_dropped():
    assert ("email", "report@cisa.gov") not in iocs("Report to report@cisa.gov")


def test_half_defanged_url_does_not_crash():
    # The plain-text pass sees "http://1.2.3[.]4/" whose brackets break urlsplit.
    found = iocs("payload at http://1.2.3[.]4/a.bin")
    assert ("url", "http://1.2.3.4/a.bin") in found


def test_onion_addresses_are_domains():
    onion = "gunrabxbig445sjqa535uaymzerj6fp4nwc6ngc2xughf2pedjdhk4ad.onion"
    assert ("domain", onion) in iocs(f"Leak site: {onion}")


def test_service_labels_with_underscore():
    assert ("domain", "_msdcs.cktime.ooguy.com") in iocs("C2 _msdcs.cktime.ooguy.com seen")


def test_evaluator_treats_schemeless_url_as_domain(tmp_path):
    bundle = tmp_path / "b.json"
    bundle.write_text('{"objects": [{"type": "indicator", "pattern": "[url:value = \'s3crts.softether.net\']"}]}',
                      encoding="utf-8")
    truth = load_ground_truth(bundle)
    assert truth["domain"] == {"s3crts.softether.net"} and truth["url"] == set()


# --- Techniques ---------------------------------------------------------------

def test_revoked_technique_id_maps_to_current():
    [t] = extract_techniques("They used T1562.001 to kill AV.", match_names=False)
    assert t.id == "T1685" and t.legacy_ids == ["T1562.001"]


def test_technique_names_in_mitigations_ignored_but_ids_kept():
    text = "Intro.\n" * 20 + "Actors used PowerShell.\nMitigations\nUse password managers. See T1566.\n"
    assert "Use password managers" not in narrative_part(text)
    ids = {t.id for t in extract_techniques(text)}
    assert "T1059.001" in ids and "T1566" in ids and "T1555.005" not in ids


def test_early_heading_is_table_of_contents():
    text = "Mitigations\n" + "Actors used PowerShell.\n" * 20
    assert narrative_part(text) == text


def test_build_compact_keeps_revoked_mapping():
    ref = lambda i: [{"source_name": "mitre-attack", "external_id": i}]
    bundle = {"objects": [
        {"type": "attack-pattern", "id": "ap--new", "name": "New", "external_references": ref("T0002")},
        {"type": "attack-pattern", "id": "ap--old", "name": "Old", "revoked": True,
         "external_references": ref("T0001.001")},
        {"type": "relationship", "relationship_type": "revoked-by", "source_ref": "ap--old", "target_ref": "ap--new"},
    ]}
    assert build_compact(bundle)["replaced"] == {"T0001.001": "T0002"}


# --- Entities -----------------------------------------------------------------

def test_royal_canadian_mounted_police_is_not_royal_ransomware():
    ids = {e.id for e in extract("Joint advisory with the Royal Canadian Mounted Police.").entities}
    assert "S1073" not in ids
    assert "S1073" in {e.id for e in extract("Royal ransomware encrypted the hosts.").entities}


# --- Evaluation ---------------------------------------------------------------

def test_score_against_stix(tmp_path):
    bundle = tmp_path / "b.json"
    bundle.write_text(
        '{"objects": ['
        '{"type": "indicator", "pattern": "[domain-name:value = \'evil.com\']"},'
        '{"type": "indicator", "pattern": "[file:hashes.MD5 = \'D41D8CD98F00B204E9800998ECF8427E\']"},'
        '{"type": "attack-pattern", "external_references": '
        '[{"source_name": "mitre-attack", "external_id": "T1562.001"}]}'
        ']}', encoding="utf-8")
    text = "C2 evil[.]com and good[.]org, T1562.001"
    by_type = {s.type: s for s in score(extract(text), load_ground_truth(bundle), text=text)}
    assert by_type["domain"].true_positives == 1 and by_type["domain"].false_positives == 1
    md5 = by_type["md5"]  # in the bundle but not in the text: missed, but not the extractor's fault
    assert md5.false_negatives == 1 and md5.not_in_text == 1 and md5.text_recall is None
    assert by_type["technique"].true_positives == 1  # old ID in truth matches T1685
