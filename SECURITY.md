# Security policy

Report issues affecting the default branch through [GitHub private vulnerability reporting](https://github.com/Wareeday/proof-cli/security/advisories/new) when available. If disabled, open a general issue requesting a private contact channel without technical details. Never post credentials, raw diffs or sensitive reports.

Include the revision, Python and Git versions, expected behavior and a minimal synthetic example in the private report. Rotate exposed keys immediately.

Run Proof in a trusted Git environment. Use disposable, secret-free runners for external changes. Keep network checks off for confidential data. Repository configuration and model output are untrusted. The experimental Python sandbox module runs subprocesses with host access and must only receive trusted code. The CLI never invokes it.
