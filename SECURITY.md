# Security policy

## The tool itself

ADInternals Lens is a **read-only** tool. It:

- reads directory data with LDAP **search** requests only (signed and sealed), as the signed-in user or an account typed into the tool;
- reads replication metadata (`msDS-ReplAttributeMetaData`, `msDS-ReplValueMetaData`), rootDSE and configuration objects;
- for "Who did it", reads the **Security** event log of one domain controller over the Windows event log remoting protocol (RPC), in a short time window;
- runs as the signed-in user and never asks for elevation; an alternate account (typed password, or smart card + PIN / Windows Hello through the Windows Security dialog) is kept in memory only (`SecureString`) and never written anywhere;
- works with smart-card-only and Protected Users admin accounts on a PAW: it uses Kerberos with DNS names and needs no password;
- **changes nothing** in the directory or on the domain controllers, and contacts no internet resource. The Switch Explorer only *prints* commands; it never runs them.

Snapshots (JSON) and HTML reports contain distinguished names, account names, DC names and timestamps. Treat them as
confidential. The `.gitignore` in this repository never commits tool output.

## Reporting a vulnerability

If you believe you have found a security issue in the **code**, please report it privately rather than opening a
public issue:

- use GitHub's **private vulnerability reporting** on this repository, or
- e-mail **support@adinternalshub.com**.

Please include the version, the environment and the steps to reproduce. You will receive an acknowledgement, and a
fix or mitigation will be prioritised.

## Supported versions

The latest release is supported. Older versions are not maintained.
