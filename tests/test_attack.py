from cti_extractor.attack_data import build_compact
from cti_extractor.entities import extract_entities
from cti_extractor.ttp import extract_techniques


def tech_ids(text, **kw):
    return {t.id for t in extract_techniques(text, **kw)}


def entity_ids(text):
    return {e.id for e in extract_entities(text)}


def test_explicit_technique_ids():
    assert tech_ids("Observed T1059.001 and T1566.", match_names=False) == {"T1059.001", "T1566"}


def test_unknown_technique_id_ignored():
    assert tech_ids("T9999 is not real", match_names=False) == set()


def test_technique_by_name():
    techs = {t.id: t for t in extract_techniques("They relied on OS Credential Dumping.")}
    assert techs["T1003"].matched_by == ["name"]


def test_subtechnique_by_full_name():
    assert "T1059.001" in tech_ids("Command and Scripting Interpreter: PowerShell was abused")


def test_ambiguous_technique_name_skipped():
    # "Local Account" is a sub-technique name under several parents
    assert tech_ids("a local account was created") == set()


def test_actor_by_alias():
    [actor] = [e for e in extract_entities("Cozy Bear returned") if e.type == "actor"]
    assert actor.id == "G0016" and actor.name == "APT29"


def test_software_detection():
    assert {"S0154", "S0002"} <= entity_ids("Cobalt Strike and Mimikatz were deployed")


def test_common_words_need_capitalisation():
    assert "G0091" not in entity_ids("the silence after the incident")
    assert "G0091" in entity_ids("the Silence group targeted banks")


def test_stoplisted_commands_ignored():
    assert entity_ids("meet at noon on the net") == set()


def test_build_compact_skips_revoked_and_deprecated():
    ref = lambda i: [{"source_name": "mitre-attack", "external_id": i}]
    bundle = {"objects": [
        {"type": "attack-pattern", "name": "A", "external_references": ref("T0001")},
        {"type": "attack-pattern", "name": "B", "revoked": True, "external_references": ref("T0002")},
        {"type": "malware", "name": "C", "x_mitre_deprecated": True, "external_references": ref("S0001")},
        {"type": "intrusion-set", "name": "D", "aliases": ["D", "Dee"], "external_references": ref("G0001")},
    ]}
    compact = build_compact(bundle)
    assert list(compact["techniques"]) == ["T0001"]
    assert compact["software"] == []
    assert compact["groups"][0]["aliases"] == ["D", "Dee"]
