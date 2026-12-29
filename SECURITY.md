# Security Policy

## Reporting a vulnerability

Please report security issues privately through GitHub:
[Report a vulnerability](https://github.com/Zouuup/landrun/security/advisories/new).
Do not open a public issue for them.

It helps to include:

- the landrun version (`landrun --version`) and kernel version (`uname -r`)
- the full landrun command line
- what the sandboxed process could do that it should not have been able to
- steps to reproduce, ideally with a minimal example

Let us know if you would like to be credited, and under what name.

## Supported versions

Security fixes are made for the latest release only.

## Scope

In scope: anything that gives a sandboxed process more access than the options
passed to landrun allow.

Usually not in scope:

- restrictions the running kernel does not support, which landrun warns about
- access granted by the options you passed, such as a broad `--rox /`
- bugs in Landlock itself, which should go to the
  [Linux kernel security team](https://docs.kernel.org/process/security-bugs.html)
