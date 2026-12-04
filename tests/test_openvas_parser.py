import sqlite3
from copy import deepcopy
from unittest.mock import patch
import shutil
import tempfile
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET

from src.parsers.openvas_xml_parser import (
    INPUT_FILE,
    DB_FILE,
    classify_severity,
    parse_result,
    parse_openvas_xml,
    validate_finding,
    store_evidence_in_database
)

class TestOpenVASParser(unittest.TestCase):

    # --------------------------------------------------------
    # Helper: create a sample OpenVAS result
    # --------------------------------------------------------

    def setUp(self):
        # Create a temporary directory for the test database.
        self.temp_dir = tempfile.TemporaryDirectory()

        self.test_db = Path(self.temp_dir.name) / "test_evidence.db"

        # Copy the existing database structure into the temporary database.
        shutil.copy2(DB_FILE, self.test_db)

        # Remove existing OpenVAS observations from the temporary copy.
        conn = sqlite3.connect(self.test_db)

        source = conn.execute(
            """
            SELECT source_id
            FROM evidence_sources
            WHERE source_name = 'OpenVAS'
            """
        ).fetchone()

        if source:
            source_id = source[0]

            conn.execute(
                """
                DELETE FROM vulnerabilities
                WHERE observation_id IN (
                    SELECT observation_id
                    FROM observations
                    WHERE source_id = ?
                )
                """,
                (source_id,)
            )

            conn.execute(
                """
                DELETE FROM observations
                WHERE source_id = ?
                """,
                (source_id,)
            )

        conn.commit()
        conn.close()

        # Redirect the importer to the temporary database.
        self.db_patcher = patch(
            "src.parsers.openvas_xml_parser.DB_FILE",
            self.test_db
        )

        self.db_patcher.start()

    def tearDown(self):
        self.db_patcher.stop()
        self.temp_dir.cleanup()

    def get_database_counts(self):
        conn = sqlite3.connect(self.test_db)

        observations = conn.execute(
            """
            SELECT COUNT(*)
            FROM observations
            WHERE source_id = (
                SELECT source_id
                FROM evidence_sources
                WHERE source_name = 'OpenVAS'
            )
            """
        ).fetchone()[0]

        vulnerabilities = conn.execute(
            """
            SELECT COUNT(*)
            FROM vulnerabilities
            WHERE observation_id IN (
                SELECT observation_id
                FROM observations
                WHERE source_id = (
                    SELECT source_id
                    FROM evidence_sources
                    WHERE source_name = 'OpenVAS'
                )
            )
            """
        ).fetchone()[0]

        conn.close()

        return observations, vulnerabilities


    def create_result(
        self,
        host="192.168.1.10",
        oid="1.3.6.1.4.1.25623.1.0.100001",
        name="Test vulnerability",
        cve="CVE-2024-0001",
        cvss="7.5",
        threat="High"
    ):

        cve_element = (
            f"<cve>{cve}</cve>"
            if cve is not None else ""
        )

        oid_attribute = (
            f'oid="{oid}"'
            if oid is not None else ""
        )

        name_element = (
            f"<name>{name}</name>"
            if name is not None else ""
        )

        cvss_element = (
            f"<cvss_base>{cvss}</cvss_base>"
            if cvss is not None else ""
        )

        threat_element = (
            f"<threat>{threat}</threat>"
            if threat is not None else ""
        )

        xml = f"""
        <result id="test-result">
            <host>{host}</host>
            <port>443/tcp</port>
            <nvt {oid_attribute}>
                {name_element}
                {cvss_element}
                {cve_element}
            </nvt>
            {threat_element}
            <description>Test description</description>
        </result>
        """

        return ET.fromstring(xml)

    # --------------------------------------------------------
    # 1. Test valid OpenVAS result
    # --------------------------------------------------------

    def test_valid_result(self):

        result = self.create_result()

        finding = parse_result(result)

        self.assertEqual(
            finding["asset_ip"],
            "192.168.1.10"
        )

        self.assertEqual(
            finding["vulnerability_code"],
            "CVE-2024-0001"
        )

        self.assertEqual(
            finding["severity"],
            "High"
        )

        self.assertEqual(
            finding["cvss_score"],
            7.5
        )

        self.assertEqual(
            finding["finding_status"],
            "detected"
        )

        self.assertTrue(validate_finding(finding))

    # --------------------------------------------------------
    # 2. Test CVE extraction
    # --------------------------------------------------------

    def test_cve_extraction(self):

        result = self.create_result(
            cve="CVE-2024-1234"
        )

        finding = parse_result(result)

        self.assertEqual(
            finding["vulnerability_code"],
            "CVE-2024-1234"
        )

    # --------------------------------------------------------
    # 3. Test severity classification
    # --------------------------------------------------------

    def test_severity_classification(self):

        self.assertEqual(
            classify_severity("Critical", 9.5),
            "Critical"
        )

        self.assertEqual(
            classify_severity("High", 7.5),
            "High"
        )

        self.assertEqual(
            classify_severity("Medium", 5.0),
            "Medium"
        )

        self.assertEqual(
            classify_severity("Low", 2.0),
            "Low"
        )

        self.assertEqual(
            classify_severity(None, 9.5),
            "Critical"
        )

    # --------------------------------------------------------
    # 4. Test invalid IP rejection
    # --------------------------------------------------------

    def test_invalid_ip(self):

        result = self.create_result(
            host="invalid-ip"
        )

        with self.assertRaises(ValueError):

            parse_result(result)

    # --------------------------------------------------------
    # 5. Test missing NVT information
    # --------------------------------------------------------

    def test_missing_nvt(self):

        xml = """
        <result>
            <host>192.168.1.10</host>
            <threat>High</threat>
        </result>
        """

        result = ET.fromstring(xml)

        with self.assertRaises(ValueError):

            parse_result(result)

    # --------------------------------------------------------
    # 6. Test invalid CVSS score
    # --------------------------------------------------------

    def test_invalid_cvss_score(self):

        result = self.create_result(
            cvss="invalid"
        )

        with self.assertRaises(ValueError):

            parse_result(result)

    # --------------------------------------------------------
    # 7. Test missing vulnerability identifier
    # --------------------------------------------------------

    def test_missing_vulnerability_identifier(self):

        result = self.create_result(
            oid=None,
            cve=None
        )

        result.attrib.pop("id", None)

        with self.assertRaises(ValueError):

            parse_result(result)

    # --------------------------------------------------------
    # 8. Test complete OpenVAS XML fixture
    # --------------------------------------------------------

    def test_parse_sample_openvas_xml(self):

        evidence_records = parse_openvas_xml(
            INPUT_FILE
        )

        self.assertEqual(
            len(evidence_records),
            1
        )

        evidence = evidence_records[0]

        self.assertEqual(
            evidence["asset_ip"],
            "192.248.93.5"
        )

        self.assertEqual(
            len(evidence["findings"]),
            2
        )

        self.assertEqual(
            evidence["findings"][0]["vulnerability_code"],
            "CVE-2024-0001"
        )

        self.assertEqual(
            evidence["findings"][1]["vulnerability_code"],
            "CVE-2024-0002"
        )

        def test_synthetic_sample_report_detection(self):

            evidence_records = parse_openvas_xml(INPUT_FILE)

            self.assertIn(
                "Synthetic sample",
                evidence_records[0]["notes"]
            )

            self.assertIn(
                "not verified vulnerabilities",
                evidence_records[0]["notes"]
            )

        def test_real_report_not_marked_as_synthetic(self):

            with tempfile.TemporaryDirectory(
                prefix="openvas_real_"
            ) as temp_dir:

                real_report = Path(temp_dir) / "report.xml"

                shutil.copyfile(INPUT_FILE, real_report)

                evidence_records = parse_openvas_xml(real_report)

                self.assertEqual(
                    evidence_records[0]["notes"],
                    "OpenVAS vulnerability assessment report."
                )

    def test_duplicate_openvas_import(self):

        evidence_records = parse_openvas_xml(INPUT_FILE)

        evidence = evidence_records[0]

        # First import.
        store_evidence_in_database(evidence, INPUT_FILE)

        first_counts = self.get_database_counts()

        # Import exactly the same report again.
        result = store_evidence_in_database(evidence, INPUT_FILE)

        second_counts = self.get_database_counts()

        self.assertEqual(result["status"], "duplicate")

        self.assertEqual(first_counts, (1, 2))
        self.assertEqual(second_counts, (1, 2))    

    def test_modified_report_creates_new_observation(self):

        evidence_records = parse_openvas_xml(INPUT_FILE)

        evidence = evidence_records[0]

        # Import the original report.
        store_evidence_in_database(evidence, INPUT_FILE)

        # Create a modified copy of the same report.
        modified_report = Path(self.temp_dir.name) / "modified_report.xml"

        shutil.copyfile(INPUT_FILE, modified_report)

        with open(modified_report, "a") as file:
            file.write("\n")

        # Parse the modified report.
        modified_evidence = parse_openvas_xml(modified_report)[0]

        # Import the modified report.
        store_evidence_in_database(
            modified_evidence,
            modified_report
        )

        observations, vulnerabilities = self.get_database_counts()

        self.assertEqual(observations, 2)
        self.assertEqual(vulnerabilities, 4)

    def test_same_report_different_hosts(self):

        evidence_records = parse_openvas_xml(INPUT_FILE)

        first_evidence = evidence_records[0]

        # Create a second host using the same report.
        second_evidence = deepcopy(first_evidence)

        second_evidence["asset_ip"] = "192.168.1.20"

        # Import evidence for both hosts.
        store_evidence_in_database(first_evidence, INPUT_FILE)

        store_evidence_in_database(second_evidence, INPUT_FILE)

        observations, vulnerabilities = self.get_database_counts()

        self.assertEqual(observations, 2)
        self.assertEqual(vulnerabilities, 4)

    def test_parse_multi_host_openvas_xml(self):

        multi_host_file = (
            Path("data/sample/openvas/multi_host_openvas.xml")
        )

        evidence_records = parse_openvas_xml(multi_host_file)

        self.assertEqual(len(evidence_records), 2)

        self.assertEqual(
            evidence_records[0]["asset_ip"],
            "192.248.93.5"
        )

        self.assertEqual(
            evidence_records[1]["asset_ip"],
            "192.248.93.6"
        )

        self.assertEqual(
            len(evidence_records[0]["findings"]),
            2
        )

        self.assertEqual(
            len(evidence_records[1]["findings"]),
            2
        )

        self.assertEqual(
            sum(len(record["findings"]) for record in evidence_records),
            4
        )

    def test_multi_host_import_and_duplicate_detection(self):

        multi_host_file = (
            Path("data/sample/openvas/multi_host_openvas.xml")
        )

        evidence_records = parse_openvas_xml(multi_host_file)

        # First import: store both hosts.
        for evidence in evidence_records:
            store_evidence_in_database(
                evidence,
                multi_host_file
            )

        first_counts = self.get_database_counts()

        self.assertEqual(first_counts, (2, 4))

        # Second import: both hosts should be detected as duplicates.
        duplicate_results = []

        for evidence in evidence_records:
            result = store_evidence_in_database(
                evidence,
                multi_host_file
            )

            duplicate_results.append(result)

        second_counts = self.get_database_counts()

        self.assertEqual(
            [result["status"] for result in duplicate_results],
            ["duplicate", "duplicate"]
        )

        self.assertEqual(second_counts, (2, 4))

    def test_modified_multi_host_report_preserves_history(self):

        multi_host_file = (
            Path("data/sample/openvas/multi_host_openvas.xml")
        )

        # Import the original report.
        evidence_records = parse_openvas_xml(multi_host_file)

        for evidence in evidence_records:
            store_evidence_in_database(
                evidence,
                multi_host_file
            )

        self.assertEqual(
            self.get_database_counts(),
            (2, 4)
        )

        # Create a modified copy of the report.
        modified_report = (
            Path(self.temp_dir.name) / "modified_multi_host.xml"
        )

        shutil.copyfile(
            multi_host_file,
            modified_report
        )

        # Change the report content to generate a new SHA-256.
        with open(modified_report, "a") as file:
            file.write("\n")

        # Parse and import the modified report.
        modified_records = parse_openvas_xml(modified_report)

        for evidence in modified_records:
            store_evidence_in_database(
                evidence,
                modified_report
            )

        observations, vulnerabilities = self.get_database_counts()

        self.assertEqual(observations, 4)
        self.assertEqual(vulnerabilities, 8)

if __name__ == "__main__":
    unittest.main()