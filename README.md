# wazuh-detection-as-code
Detection-as-Code framework for Wazuh SIEM featuring version-controlled detection rules, automated validation, regression testing, and CI/CD deployment using GitHub Actions.

## Windows Sysmon baseline

[Rule 100500](rules/windows/sysmon_powershell.xml) comes from the Wazuh manager's `/var/ossec/etc/rules/local_rules.xml`. It raises a level 8 alert when a Sysmon process creation event (Event ID 1) has a `win.eventdata.image` value matching `powershell.exe`.

Routine administration and automation can also trigger this rule. A PowerShell launch alone does not establish malicious activity.
