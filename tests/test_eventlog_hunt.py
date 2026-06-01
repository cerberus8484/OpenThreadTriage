"""Tests fuer hunting.eventlog_hunt — EventLogHunt."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from collectors.base_collector import CollectedArtifact
from hunting.eventlog_hunt import _RULE_MAP, EventLogHunt, _parse_event_id


def _make_artifact(event_id: int, log: str = "Security", rid: int = 1, msg: str = "test") -> CollectedArtifact:
    """Erstellt ein Test-Event-Log-Artefakt."""
    return CollectedArtifact(
        source="windows_eventlog",
        artifact_type="event_log_entry",
        name=f"{log}/{event_id}",
        value=f"EventID:{event_id} | Log:{log} | Time:2026-05-26T10:00:00 | RecordID:{rid} | Msg:{msg}",
        raw_ref=f"RecordID:{rid}",
        timestamp="2026-05-26T10:00:00",
    )


class TestEventLogHuntEmpty(unittest.TestCase):
    def test_empty_artifacts_returns_empty(self):
        self.assertEqual(EventLogHunt().hunt([]), [])

    def test_non_eventlog_artifacts_ignored(self):
        art = CollectedArtifact(
            source="security_check", artifact_type="check_result",
            name="antivirus", value="ok", raw_ref=None, timestamp="",
        )
        self.assertEqual(EventLogHunt().hunt([art]), [])

    def test_wrong_source_ignored(self):
        art = CollectedArtifact(
            source="other_source", artifact_type="event_log_entry",
            name="Security/4625", value="x", raw_ref=None, timestamp="",
        )
        self.assertEqual(EventLogHunt().hunt([art]), [])

    def test_unknown_event_id_ignored(self):
        art = _make_artifact(9999)  # Unbekannte EventID
        self.assertEqual(EventLogHunt().hunt([art]), [])


class TestEventLogHuntRules(unittest.TestCase):
    """Jede Regel einzeln testen."""

    def _single(self, eid: int, log: str = "Security") -> list:
        return EventLogHunt().hunt([_make_artifact(eid, log)])

    def test_4625_failed_logon(self):
        result = self._single(4625)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "hunt_failed_logon")
        self.assertEqual(result[0].severity, "warning")
        self.assertEqual(result[0].confidence, "medium")
        self.assertEqual(result[0].category, "auth_failure")

    def test_4648_explicit_credentials(self):
        result = self._single(4648)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "hunt_explicit_credential_logon")
        self.assertEqual(result[0].severity, "warning")

    def test_4776_ntlm(self):
        result = self._single(4776)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "hunt_ntlm_auth")
        self.assertEqual(result[0].severity, "info")

    def test_4672_special_privileges(self):
        result = self._single(4672)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "hunt_special_privileges")
        self.assertEqual(result[0].severity, "info")

    def test_4720_account_created(self):
        result = self._single(4720)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "hunt_account_created")
        self.assertEqual(result[0].severity, "warning")
        self.assertEqual(result[0].confidence, "high")

    def test_4722_account_enabled(self):
        result = self._single(4722)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "hunt_account_enabled")
        self.assertEqual(result[0].severity, "warning")

    def test_4725_account_disabled(self):
        result = self._single(4725)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "hunt_account_disabled")
        self.assertEqual(result[0].severity, "info")

    def test_4726_account_deleted(self):
        result = self._single(4726)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "hunt_account_deleted")
        self.assertEqual(result[0].severity, "warning")
        self.assertEqual(result[0].confidence, "high")

    def test_4732_group_member_added(self):
        result = self._single(4732)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "hunt_group_member_added")
        self.assertEqual(result[0].severity, "warning")

    def test_4733_group_member_removed(self):
        result = self._single(4733)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "hunt_group_member_removed")
        self.assertEqual(result[0].severity, "info")

    def test_4698_task_created(self):
        result = self._single(4698)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "hunt_scheduled_task_created")
        self.assertEqual(result[0].severity, "warning")
        self.assertEqual(result[0].confidence, "high")

    def test_4699_task_deleted(self):
        result = self._single(4699)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "hunt_scheduled_task_deleted")
        self.assertEqual(result[0].severity, "info")

    def test_4702_task_updated(self):
        result = self._single(4702)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "hunt_scheduled_task_updated")
        self.assertEqual(result[0].severity, "warning")

    def test_4697_service_installed_sec(self):
        result = self._single(4697)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "hunt_service_installed_sec")
        self.assertEqual(result[0].confidence, "high")

    def test_7045_new_service(self):
        result = self._single(7045, log="System")
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "hunt_new_service")
        self.assertEqual(result[0].severity, "warning")
        self.assertEqual(result[0].confidence, "high")

    def test_4688_process_created(self):
        result = self._single(4688)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "hunt_process_created")
        self.assertEqual(result[0].severity, "info")

    def test_1102_security_log_cleared_is_critical(self):
        result = self._single(1102)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "hunt_security_log_cleared")
        self.assertEqual(result[0].severity, "critical")
        self.assertEqual(result[0].confidence, "high")

    def test_104_system_log_cleared_is_critical(self):
        result = self._single(104, log="System")
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "hunt_system_log_cleared")
        self.assertEqual(result[0].severity, "critical")


class TestEventLogHuntFindingStructure(unittest.TestCase):
    def test_finding_has_evidence(self):
        result = EventLogHunt().hunt([_make_artifact(4625)])
        self.assertEqual(len(result[0].evidence), 1)

    def test_evidence_source_is_windows_eventlog(self):
        result = EventLogHunt().hunt([_make_artifact(4625)])
        self.assertEqual(result[0].evidence[0].source, "windows_eventlog")

    def test_evidence_check_id_contains_event_id(self):
        result = EventLogHunt().hunt([_make_artifact(4698)])
        self.assertIn("4698", result[0].evidence[0].check_id)

    def test_finding_id_unique_per_event(self):
        artifacts = [_make_artifact(4625, rid=i) for i in range(5)]
        results = EventLogHunt().hunt(artifacts)
        ids = [f.finding_id for f in results]
        self.assertEqual(len(ids), len(set(ids)))

    def test_finding_title_contains_eventlog_prefix(self):
        result = EventLogHunt().hunt([_make_artifact(4625)])
        self.assertIn("[EventLog]", result[0].title)

    def test_finding_recommendation_not_empty(self):
        for eid in _RULE_MAP:
            result = EventLogHunt().hunt([_make_artifact(eid)])
            if result:
                self.assertTrue(len(result[0].recommendation) > 10,
                                f"EventID {eid} hat zu kurze Empfehlung")

    def test_no_malware_claim_in_summary(self):
        """Kein Finding darf Malware-Vokabular enthalten."""
        forbidden = ["malware", "infiziert", "kompromittiert", "infiziert", "gehackt"]
        for eid in _RULE_MAP:
            result = EventLogHunt().hunt([_make_artifact(eid)])
            for finding in result:
                text = (finding.summary + finding.title + finding.recommendation).lower()
                for word in forbidden:
                    self.assertNotIn(word, text,
                                     f"EventID {eid} enthält verbotenes Wort '{word}'")


class TestEventLogHuntNoiseReduction(unittest.TestCase):
    def test_4625_max_10_per_run(self):
        """Failed Logon wird auf max 10 Findings begrenzt."""
        artifacts = [_make_artifact(4625, rid=i) for i in range(20)]
        results = EventLogHunt().hunt(artifacts)
        count_4625 = sum(1 for f in results if f.rule_id == "hunt_failed_logon")
        self.assertLessEqual(count_4625, 10)

    def test_4672_max_3_per_run(self):
        """Sonderrechte wird auf max 3 begrenzt (sehr frequent)."""
        artifacts = [_make_artifact(4672, rid=i) for i in range(10)]
        results = EventLogHunt().hunt(artifacts)
        count = sum(1 for f in results if f.rule_id == "hunt_special_privileges")
        self.assertLessEqual(count, 3)

    def test_4688_max_5_per_run(self):
        """Prozess erstellt auf max 5 begrenzt."""
        artifacts = [_make_artifact(4688, rid=i) for i in range(15)]
        results = EventLogHunt().hunt(artifacts)
        count = sum(1 for f in results if f.rule_id == "hunt_process_created")
        self.assertLessEqual(count, 5)

    def test_mixed_events_each_within_limit(self):
        """Gemischte Events — jede Regel bleibt unter ihrem Limit."""
        artifacts = (
            [_make_artifact(4625, rid=i) for i in range(15)] +
            [_make_artifact(4698, rid=i + 100) for i in range(15)] +
            [_make_artifact(7045, "System", rid=i + 200) for i in range(15)]
        )
        results = EventLogHunt().hunt(artifacts)
        from collections import Counter
        counts = Counter(f.rule_id for f in results)
        self.assertLessEqual(counts["hunt_failed_logon"], 10)
        self.assertLessEqual(counts["hunt_scheduled_task_created"], 10)
        self.assertLessEqual(counts["hunt_new_service"], 10)

    def test_20_diverse_events_produce_findings(self):
        """20 verschiedene Events erzeugen mindestens 15 Findings."""
        from collectors.eventlog.windows_eventlog import WATCH_EVENT_IDS
        artifacts = [
            _make_artifact(eid, WATCH_EVENT_IDS.get(eid, ("Security",))[0], rid=i)
            for i, eid in enumerate(_RULE_MAP.keys())
        ]
        results = EventLogHunt().hunt(artifacts)
        self.assertGreaterEqual(len(results), 15)


class TestParseEventId(unittest.TestCase):
    def test_security_slash_id(self):
        art = _make_artifact(4625)
        self.assertEqual(_parse_event_id(art), 4625)

    def test_system_slash_id(self):
        art = _make_artifact(7045, log="System")
        self.assertEqual(_parse_event_id(art), 7045)

    def test_invalid_name_returns_zero(self):
        art = CollectedArtifact(
            source="windows_eventlog", artifact_type="event_log_entry",
            name="invalid", value="", raw_ref=None, timestamp="",
        )
        self.assertEqual(_parse_event_id(art), 0)

    def test_no_name_attr_returns_zero(self):
        self.assertEqual(_parse_event_id(object()), 0)


class TestRuleMapCompleteness(unittest.TestCase):
    def test_all_rules_have_8_fields(self):
        for eid, entry in _RULE_MAP.items():
            self.assertEqual(len(entry), 8, f"EventID {eid} hat {len(entry)} statt 8 Felder")

    def test_severity_values_valid(self):
        valid = {"info", "warning", "critical"}
        for eid, entry in _RULE_MAP.items():
            self.assertIn(entry[1], valid, f"EventID {eid}: Severity '{entry[1]}' ungültig")

    def test_confidence_values_valid(self):
        valid = {"low", "medium", "high"}
        for eid, entry in _RULE_MAP.items():
            self.assertIn(entry[2], valid, f"EventID {eid}: Confidence '{entry[2]}' ungültig")

    def test_max_per_run_is_positive(self):
        for eid, entry in _RULE_MAP.items():
            self.assertGreater(entry[7], 0, f"EventID {eid}: max_per_run muss > 0 sein")

    def test_minimum_17_rules(self):
        self.assertGreaterEqual(len(_RULE_MAP), 17)


if __name__ == "__main__":
    unittest.main()
