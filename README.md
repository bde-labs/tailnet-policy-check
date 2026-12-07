# tailnet-policy-check

Lint Tailscale policy files (HuJSON) offline, before you push them to the control plane.

[![Checks](https://github.com/bde-labs/tailnet-policy-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/tailnet-policy-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

> This is an engineering demo on made-up policies only. It is not security advice. Tailscale's control plane is the authority; a pass does not mean a policy is safe. The rules follow documentation read November 27, 2026 and re-checked December 1, 2026.

## Quickstart

```sh
# Run once without installing
uvx --from git+https://github.com/bde-labs/tailnet-policy-check tailnet-policy-check policy.hujson

# Or install the command
pipx install git+https://github.com/bde-labs/tailnet-policy-check

# Or work from a checkout
git clone https://github.com/bde-labs/tailnet-policy-check.git && cd tailnet-policy-check
python3 -B -m tailnet_policy_check samples/01-clean.hujson
bash check
```

A clean policy prints nothing and exits 0:

```console
$ python3 -B -m tailnet_policy_check samples/01-clean.hujson
$ echo $?
0
```

A bad policy prints one line per finding and exits 1:

```console
$ python3 -B -m tailnet_policy_check samples/03-names-bad.hujson
samples/03-names-bad.hujson:3 names-autogroups error: groups key eng must start with 'group:' [Groups: names must start with group:]
samples/03-names-bad.hujson:4 names-autogroups error: group group:a cannot contain another group (group:b) [Groups: groups cannot contain other groups]
samples/03-names-bad.hujson:7 names-autogroups error: tagOwners key web must start with 'tag:' [tagOwners: keys must start with tag:]
samples/03-names-bad.hujson:8 names-autogroups error: invalid tag name tag:web_1: after 'tag:' must start with a letter and use ASCII letters, digits, and dashes only [Tags: naming syntax]
...
samples/03-names-bad.hujson:20 names-autogroups error: tag tag:db is used but not defined in tagOwners [tagOwners: tags must be defined before use]
$ echo $?
1
```

`--json` gives the same findings as one JSON document:

```console
$ python3 -B -m tailnet_policy_check --json samples/13-sshtests-bad.hujson
{
  "files": [
    "samples/13-sshtests-bad.hujson"
  ],
  "findings": [
    {
      "check_id": "tests",
      "file": "samples/13-sshtests-bad.hujson",
      "line": 3,
      "message": "sshTests entry is missing required non-empty array 'dst'",
      "rule": "SSH tests: dst is required",
      "severity": "error"
    },
    ...
  ],
  "summary": {
    "errors": 2,
    "infos": 0,
    "warnings": 0
  }
}
$ echo $?
1
```

## Usage

```sh
python3 -B -m tailnet_policy_check [--json] FILE...
tailnet-policy-check [--json] FILE...      # after pip/pipx install
bash check                                 # unit tests + sample exit codes
```

- Give one or more policy files. The `gitops-acl-action` default file is `policy.hujson`.
- Text output: one line per finding, in the form `FILE:LINE CHECK_ID SEVERITY: MESSAGE [RULE]`.
- `--json` output: an object with `files`, `findings` (each with `file`, `line`, `check_id`, `severity`, `message`, `rule`), and `summary` (`errors`, `warnings`, `infos`).
- Severities are `error`, `warning`, and `info`. Only errors change the exit code.

### HuJSON input

HuJSON accepts `//` and `/* */` comments and trailing commas. The parser removes comments and trailing commas outside strings, then parses strict JSON. A leading BOM and CRLF line endings are accepted. Line numbers in findings refer to the original file.

Input is rejected (exit 2) when the file cannot be read, is larger than 10485760 bytes, is not UTF-8, has an unterminated block comment, is not valid JSON after cleanup (including `NaN` and `Infinity`), or has a root that is not an object.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No errors. Warnings and info findings can still print. |
| `1` | At least one error finding. |
| `2` | Usage or input error: no files, an unknown option, `--json` more than once, or a file that cannot be read or parsed. A message starting with `error:` goes to stderr. |

Examples from `bash check`: `samples/05-warnings-only.hujson` exits 0 with seven warning/info findings; `samples/14-invalid-syntax.hujson` exits 2 with `error: samples/14-invalid-syntax.hujson: invalid JSON at line 4`; no arguments exits 2 with `error: expected [--json] FILE...`.

## Checks

Each finding carries a `check_id` (the check family) and a `rule` (the documented rule it maps to).

### `names-autogroups`

| Severity | Rule |
| --- | --- |
| error | `groups`, `tagOwners`, `postures`, `hosts` must be objects |
| error | Groups: names must start with `group:`; members must be strings; groups cannot contain other groups |
| error | tagOwners: keys must start with `tag:`; owners must be strings |
| warning | tagOwners: an empty owner list means `autogroup:admin` |
| error | Tags: after `tag:`, a name must start with a letter and use ASCII letters, digits, and dashes only |
| error | tagOwners: a tag used in `groups`, `tagOwners`, `grants`, `acls`, `ssh`, `tests`, or `autoApprovers` must be defined in `tagOwners` |
| error | Postures: keys must start with `posture:` |
| error | Hosts: host aliases cannot contain `@` |
| error | Autogroups: `autogroup:self` only as a `dst` |
| error | Autogroups: cannot use `autogroup:self` with `autogroup:tagged` in the same rule |
| error | Autogroups: cannot mix `autogroup:member` and `autogroup:members` in one file |
| warning | Autogroups: `autogroup:members` is legacy; prefer `autogroup:member` |
| error | Autogroups: domain autogroups (`user:*@domain`, `localpart:*@domain`) must use `*` as the local part, with no other wildcards |
| error | Autogroups: domain must not be a known shared email domain (only `gmail.com` is checked; the list is open-ended) |

### `grants-acls`

| Severity | Rule |
| --- | --- |
| error | Grants: `src` and `dst` are required arrays of strings; a grant must include `ip`, `app`, or both |
| error | Grants ip: port must be `*`, 1-65535, or `start-end`; numeric IANA protocol must be 1 to 255; protocol syntax |
| warning | Grants ip: protocol name not in the documented common aliases table (for example `ftp:21`) |
| error | Grants: `app` must be an object; keys have form `<domain>/<capability>`; values are arrays of JSON objects |
| warning | ACLs: the `acls` section is legacy; docs recommend `grants` |
| warning | ACLs: legacy `users` key (use `src`) and legacy `ports` key (use `dst`) |
| error | ACLs: `action` can only be `accept`; `src` and `dst` are required arrays of strings |
| error | ACLs: `proto` must be an IANA number 1-255 or a supported named alias |
| error | ACLs: `dst` must be in `<host>:<ports>` form |
| error | ACLs: protocols other than TCP, UDP, and SCTP only support `*` as the port |

### `tests`

| Severity | Rule |
| --- | --- |
| error | Tests: `src` is required and does not support `*` wildcards |
| warning | Tests: legacy `allow` key (use `accept`) |
| error | Tests: destinations do not support `*` wildcards or CIDR (subnet) notation |
| error | Tests: a destination requires one numeric port |
| warning | Tests: ICMP tests should use port 0 |
| error | Tests: referenced groups must be defined in `groups`; host aliases must be defined in `hosts` |
| error | SSH tests: `src` and `dst` are required; `accept`, `check`, and `deny` must be arrays of strings |
| error | SSH tests: referenced groups, tags, and host aliases must be defined |

### `ssh`

| Severity | Rule |
| --- | --- |
| error | SSH: `action` is `accept` or `check`; `src`, `dst`, and `users` are required arrays of strings |
| error | SSH dst: no `*`; no port (SSH uses port 22) |
| error | SSH dst: only a tag, `autogroup:self`, or the same single user as `src` |
| error | SSH dst: `autogroup:self` requires user sources |
| error | SSH: a rule from a tagged device cannot be in `check` mode |
| info | SSH checkPeriod: documented as available on Premium and Enterprise plans only |
| error | SSH checkPeriod: must be between `1m` and `168h`, or `always` |
| warning | SSH checkPeriod: `always` can break automation that opens many connections |
| warning | SSH: tagged `dst` with `autogroup:nonroot`; docs advise to "consider replacing autogroup:nonroot" |

## Limits

- This tool does not contact a control plane. Tailscale's control plane is the authority; a pass does not mean a policy is safe.
- The rules follow documentation read November 27, 2026 and re-checked December 1, 2026.
- Documentation ambiguities:
  - The documentation describes `sshTests` `accept` and `check` as disallow lists in one place; this demo treats them as allow lists.
  - The documentation for `ssh` `src` also repeats the description of `dst`.
- Open facts not checked against a live control plane include the full set of shared email domains, protocol aliases, exact selector acceptance, and behavior of SSH tests and check periods.
- The samples in `samples/` are made-up policies only.

## Contributing

- Issues: https://github.com/bde-labs/tailnet-policy-check/issues
- Discussions: https://github.com/bde-labs/tailnet-policy-check/discussions

Run `bash check` before you open a pull request. It must print `check: ok` and exit 0.
