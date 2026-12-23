# VISI range (Windows Server 2025, Sysmon)

Datasets recorded by VISI, a Texas nonprofit, on a disposable lab VM.

## Machines

- A Windows Server 2025 (Server Core, evaluation) VM with Sysmon. The VM has no internet access and is rolled back to a clean snapshot after every recording.

## How the data is made

Each emulation is a list of PowerShell commands run a few seconds apart by a local administrator. Malware is never run: programs are harmless stand-ins named like the real ones, network endpoints are RFC 5737 addresses or `.invalid` names, and wallet strings are placeholders. Each dataset is the full output for the emulation window, with addresses in documentation ranges.
