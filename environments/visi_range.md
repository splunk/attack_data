# VISI range (Debian 13, Sysmon for Linux, auditd)

Datasets recorded by VISI, a Texas nonprofit, on a disposable lab VM.

## Machines

- `lab-linux-01`: Debian 13 (trixie) VM with Sysmon for Linux and auditd. The VM has no internet access.

## Users

- `labadmin`: the administrator account the recorder logs in with; emulation steps run as root through sudo.
- `victim`: an ordinary user for the steps that run in user context.

## How the data is made

Each emulation is a list of shell commands run a few seconds apart. Malware is never run: programs are harmless stand-ins named like the real ones, network endpoints are RFC 5737 addresses or `.invalid` names, and wallet strings are placeholders. Each dataset is the full output for the emulation window, with addresses in documentation ranges.
