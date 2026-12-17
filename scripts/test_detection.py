"""Run the Sysmon regression cases in a disposable Wazuh manager."""

import subprocess
from pathlib import Path


IMAGE = "wazuh/wazuh-manager:4.14.5@sha256:824ff13d446682cd3bd5960479ce0d1d6a9fed8fdbc0ce31a4f0f3b9a97a7734"
ROOT = Path(__file__).resolve().parents[1]

TEST = """
cd /var/ossec
# Restore packaged defaults normally installed by the manager entrypoint.
cp -a data_tmp/exclusion/var/ossec/etc/. etc/
cat /rules/sysmon_powershell.xml > etc/rules/local_rules.xml
cp /tests/eventchannel.xml ruleset/decoders/0004-test-eventchannel.xml

bin/wazuh-db
bin/wazuh-analysisd
for attempt in {1..30}; do
    if [[ -S queue/sockets/logtest ]]; then
        bin/wazuh-logtest -U 100500:8:windows_eventchannel < /tests/events/powershell.json
        bin/wazuh-logtest -U 61603:0:windows_eventchannel < /tests/events/notepad.json
        exit 0
    fi
    sleep 1
done
echo 'Wazuh logtest socket did not become ready' >&2
tail logs/ossec.log >&2
exit 1
"""

if __name__ == "__main__":
    raise SystemExit(subprocess.call([
        "docker", "run", "--rm", "--network", "none",
        "-v", f"{ROOT / 'rules' / 'windows'}:/rules:ro",
        "-v", f"{ROOT / 'tests'}:/tests:ro",
        "--entrypoint", "/bin/bash", IMAGE, "-ec", TEST,
    ]))
