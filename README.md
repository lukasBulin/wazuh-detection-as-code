# wazuh-detection-as-code
Version-controlled Wazuh SIEM detection rules with automated XML validation and detection regression tests.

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

## Test detection behavior

From the repository root, run with Python 3 and Docker running Linux containers:

```sh
python scripts/test_detection.py
```

The separate `detection-regression` GitHub Actions job runs the same test. Docker pulls the digest-pinned official Wazuh manager 4.14.5 image on first use. The disposable container has no network access and mounts the rule and test inputs read-only. No running manager or VM is needed.

Each synthetic [Sysmon Event 1 sample](tests/events) goes through `wazuh-logtest -U` separately. PowerShell must trigger **100500 at level 8**. Notepad must finish on Wazuh's built-in **61603 at level 0** (Sysmon process creation), so an undecoded event cannot pass as a negative. Missing Docker, engine failures, and mismatched results fail the command.

`wazuh-logtest` treats raw JSON on stdin as `json`, not Windows agent traffic. A [test-only decoder](tests/eventchannel.xml) runs Wazuh's JSON decoder before the generic one and labels the fixture as `windows_eventchannel`. This tests the manager's rules, not agent collection or transport. Do not deploy the test decoder.
