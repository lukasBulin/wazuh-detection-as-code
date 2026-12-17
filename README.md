# wazuh-detection-as-code
Version-controlled Wazuh SIEM detection rules with automated XML validation.

## Validate rules

Run from the repository root with Python 3 (standard library only):

```sh
python -m unittest discover -s tests
python scripts/validate_rules.py
```

The validator recursively checks `rules/` for `*.xml` files. Each file must be well-formed XML with at least one `<rule>`. Each rule needs a globally unique numeric `id` from 100000 to 120000, a numeric `level` from 0 to 16 (both ranges inclusive), and a nonblank `<description>`. Field values are allowed; stray text between elements is not.

GitHub Actions runs both commands with read-only permissions on pull requests targeting `main` and pushes to `main`. These checks do not load rules into Wazuh, test detection behavior, or deploy changes.

## Windows Sysmon baseline

[Rule 100500](rules/windows/sysmon_powershell.xml) comes from the Wazuh manager's `/var/ossec/etc/rules/local_rules.xml`. It raises a level 8 alert when a Sysmon process creation event (Event ID 1) has a `win.eventdata.image` value matching `powershell.exe`.

Routine administration and automation can also trigger this rule. A PowerShell launch alone does not establish malicious activity.
