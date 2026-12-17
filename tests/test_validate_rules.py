import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.validate_rules import validate


def rule(attributes='id="100500" level="8"', body="<description>Example</description>"):
    return f"<rule {attributes}>{body}</rule>"


class ValidateRulesTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def write(self, xml, name="sample.xml"):
        path = self.directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(xml, encoding="utf-8")

    def test_boundaries_and_field_values(self):
        fields = """
            <if_group>sysmon_event1</if_group>
            <field name="message">count > 5</field>
            <description>Example $(message)</description>
            <group>windows,sysmon,</group>
        """
        low = rule('id="100000" level="0"', fields)
        high = rule('id="120000" level="16"')
        self.write(f'<group name="custom">{low}{high}</group>')
        self.assertEqual(validate(self.directory), [])

    def test_invalid_attributes(self):
        for attributes, expected in [
            ('level="8"', "missing id"),
            ('id="100500"', "missing level"),
            ('id="100_500" level="8"', "id must be numeric"),
            ('id="99999" level="8"', "100000-120000"),
            ('id="120001" level="8"', "100000-120000"),
            ('id="100500" level="high"', "level must be numeric"),
            ('id="100500" level="-1"', "level must be numeric"),
            ('id="100500" level="17"', "0-16"),
        ]:
            with self.subTest(attributes=attributes):
                self.write(rule(attributes))
                self.assertIn(expected, validate(self.directory)[0])

    def test_missing_or_blank_description(self):
        for body in ["", "<description/>", "<description> \n </description>"]:
            with self.subTest(body=body):
                self.write(rule(body=body))
                self.assertIn("missing or empty description", validate(self.directory)[0])

    def test_duplicates_within_and_across_files(self):
        self.write(f"<group>{rule()}{rule()}</group>")
        self.write(rule('id="0100500" level="3"'), "windows/nested.xml")
        errors = validate(self.directory)
        self.assertEqual(len(errors), 2)
        for error in errors:
            self.assertIn("duplicate ID 100500", error)
            self.assertIn("sample.xml: rule #1", error)
        self.assertIn("nested.xml", errors[1])

    def test_stray_text_before_and_between_elements(self):
        self.write(rule(body="oops<if_group>event</if_group>><description>OK</description>"))
        errors = validate(self.directory)
        self.assertIn("unexpected text inside <rule>", errors[0])
        self.assertIn("unexpected text after </if_group>: '>'", errors[1])

    def test_malformed_xml_does_not_hide_other_errors(self):
        self.write("<group>", "broken.xml")
        self.write("<group/>")
        errors = validate(self.directory)
        self.assertIn("broken.xml: cannot parse XML", errors[0])
        self.assertIn("sample.xml: no <rule>", errors[1])

    def test_empty_directory_fails(self):
        self.assertIn("no XML rule files", validate(self.directory)[0])
