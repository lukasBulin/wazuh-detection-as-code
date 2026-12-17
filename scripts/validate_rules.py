"""Check Wazuh rule XML against repository policy."""

import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def check_number(rule, attribute, minimum, maximum, location, errors):
    value = rule.get(attribute)
    if value is None:
        errors.append(f"{location}: missing {attribute}")
    elif not (value.isascii() and value.isdecimal()):
        errors.append(f"{location}: {attribute} must be numeric, got {value!r}")
    else:
        digits = value.lstrip("0") or "0"
        if len(digits) <= len(str(maximum)) and minimum <= int(digits) <= maximum:
            return int(digits)
        errors.append(f"{location}: {attribute} must be {minimum}-{maximum}, got {value!r}")
    return None


def validate(directory):
    errors = []
    seen = {}
    paths = sorted(directory.rglob("*.xml"))
    if not paths:
        return [f"{directory}: no XML rule files found"]

    for path in paths:
        try:
            root = ET.parse(path).getroot()
        except (ET.ParseError, LookupError, ValueError, OSError) as exc:
            errors.append(f"{path}: cannot parse XML: {exc}")
            continue

        for element in root.iter():
            # A rule's <group> field holds labels, unlike the outer <group> container.
            if (len(element) or element.tag == "rule") and (element.text or "").strip():
                errors.append(f"{path}: unexpected text inside <{element.tag}>: {element.text.strip()!r}")
            if (element.tail or "").strip():
                errors.append(f"{path}: unexpected text after </{element.tag}>: {element.tail.strip()!r}")

        rules = list(root.iter("rule"))
        if not rules:
            errors.append(f"{path}: no <rule> elements found")
        for index, rule in enumerate(rules, 1):
            location = f"{path}: rule #{index} (id={rule.get('id')!r})"
            rule_id = check_number(rule, "id", 100000, 120000, location, errors)
            if rule_id is not None:
                if rule_id in seen:
                    errors.append(f"{location}: duplicate ID {rule_id}; first at {seen[rule_id]}")
                else:
                    seen[rule_id] = location
            check_number(rule, "level", 0, 16, location, errors)
            if not (rule.findtext("description") or "").strip():
                errors.append(f"{location}: missing or empty description")

    return errors


if __name__ == "__main__":
    problems = validate(Path("rules"))
    if problems:
        for problem in problems:
            print(problem, file=sys.stderr)
        sys.exit(1)
    print("Rule validation passed.")
