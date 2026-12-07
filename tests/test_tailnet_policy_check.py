import contextlib
import io
import json
import sys
import unittest
from typing import Any, Dict, List
from unittest import mock
from tailnet_policy_check.core import Checker, InputError, parse
from tailnet_policy_check.__main__ import main, main_cli


class PolicyTests(unittest.TestCase):
    def lint(self, data: Dict[str, Any]) -> List[Dict[str, Any]]:
        obj, lines = parse(json.dumps(data))
        return Checker(obj, lines, 'memory').run()

    def errors(self, data: Dict[str, Any], kind: str) -> List[Dict[str, Any]]:
        return [f for f in self.lint(data) if f['severity'] == 'error' and f['check_id'] == kind]

    def sample(self, name: str) -> Any:
        with open('samples/' + name, encoding='utf-8') as f:
            return parse(f.read())

    def test_01_clean_policy_and_hujson_equivalence(self) -> None:
        a, al = self.sample('01-clean.hujson')
        b, bl = self.sample('02-clean-comments.hujson')
        self.assertEqual(a, b)
        self.assertEqual(Checker(a, al, '').run(), [])
        self.assertEqual(Checker(b, bl, '').run(), [])

    def test_02_hujson_preserves_strings_and_line_numbers(self) -> None:
        obj, lines = parse('{\n"url":"https://example.com/*,}",\n"grants":[{\n"src":[],\n"ip":["*"],\n"dst":[\n\n"tag:missing"]}]}')
        self.assertEqual(obj['url'], 'https://example.com/*,}')
        self.assertEqual(Checker(obj, lines, '').run()[0]['line'], 8)
        _, positions = parse('{\n  "empty": {},\n  "items": [\n    [],\n    {\n      "key":\n      "value"\n    }\n  ]\n}')
        self.assertEqual(positions[('empty',)], 2)
        self.assertEqual(positions[('items', 0)], 4)
        self.assertEqual(positions[('items', 1)], 5)
        self.assertEqual(positions[('items', 1, '@key')], 6)
        self.assertEqual(positions[('items', 1, 'key')], 7)

    def test_03_hujson_invalid_inputs_raise(self) -> None:
        for s in ('{/*', '{"x":NaN}', '["not", "an", "object"]', '[1,,2]'):
            with self.assertRaises(InputError):
                parse(s)

    def test_04_groups_prefix_and_nested_group(self) -> None:
        self.assertEqual(len(self.errors({'groups': {'eng': [], 'group:a': ['group:b']}}, 'names-autogroups')), 2)

    def test_05_tag_naming_allowlist_and_tagowners_prefix(self) -> None:
        for tag in ('web', 'tag:web_1', 'tag:1web', 'tag:web.1', 'tag:'):
            self.assertTrue(self.errors({'tagOwners': {tag: ['x']}}, 'names-autogroups'))
        self.assertFalse(self.errors({'tagOwners': {'tag:web-1': ['x']}}, 'names-autogroups'))

    def test_06_tagowners_empty_warning(self) -> None:
        self.assertEqual([f['severity'] for f in self.lint({'tagOwners': {'tag:web': []}})], ['warning'])

    def test_07_posture_prefix_and_host_alias_at_sign(self) -> None:
        self.assertEqual(len(self.errors({'postures': {'bad': []}, 'hosts': {'me@home': 'x'}}, 'names-autogroups')), 2)

    def test_08_undefined_tag_across_sections(self) -> None:
        d = {'grants': [{'src': [], 'dst': ['tag:a'], 'ip': ['*']}], 'autoApprovers': {'routes': {'192.0.2.0/24': ['tag:b']}, 'exitNode': ['tag:c']}}
        self.assertEqual(len(self.errors(d, 'names-autogroups')), 3)

    def test_09_autogroup_self_placement_and_tagged_conflict(self) -> None:
        d = {'grants': [{'src': ['autogroup:self', 'autogroup:tagged'], 'dst': [], 'ip': ['*']}]}
        self.assertEqual(len(self.errors(d, 'names-autogroups')), 2)

    def test_10_autogroup_member_and_members_rules(self) -> None:
        def policy(src: List[str]) -> Dict[str, Any]:
            return {'grants': [{'src': src, 'dst': [], 'ip': ['*']}]}
        self.assertEqual([f['severity'] for f in self.lint(policy(['autogroup:member', 'autogroup:members']))], ['error'])
        self.assertEqual([f['severity'] for f in self.lint(policy(['autogroup:members']))], ['warning'])

    def test_11_domain_autogroup_wildcards_and_shared_domain(self) -> None:
        for value, count in [('user:*@example.com', 0), ('user:b*@example.com', 1), ('localpart:*@Gmail.com', 1)]:
            self.assertEqual(len(self.errors({'ssh': [{'action': 'accept', 'src': [], 'dst': [], 'users': [value]}]}, 'names-autogroups')), count)

    def test_12_grant_missing_required_fields(self) -> None:
        d = {'grants': [{'src': [], 'dst': []}, {'dst': [], 'ip': []}, {'src': [], 'dst': 'x', 'ip': []}]}
        self.assertEqual(len(self.errors(d, 'grants-acls')), 3)

    def test_13_grant_ip_selectors_and_unknown_proto_warning(self) -> None:
        def policy(s: str) -> Dict[str, Any]:
            return {'grants': [{'src': [], 'dst': [], 'ip': [s]}]}
        for s in ('tcp:443', 'icmp:*', '6:80-90', '80', '8000-8080', '*'):
            self.assertEqual(self.lint(policy(s)), [])
        self.assertEqual(self.lint(policy('ftp:21'))[0]['severity'], 'warning')
        for s in ('0:*', '256:*', '06:80', 'tcp:0', 'tcp:70000', 'tcp:90-80', 'TCP:80'):
            self.assertTrue(self.errors(policy(s), 'grants-acls'))

    def test_14_grant_app_format(self) -> None:
        def policy(app: Any) -> Dict[str, Any]:
            return {'grants': [{'src': [], 'dst': [], 'app': app}]}
        self.assertFalse(self.errors(policy({'example.com/cap': [{}]}), 'grants-acls'))
        self.assertEqual(len(self.errors(policy({'nodot/cap': ['bad']}), 'grants-acls')), 2)

    def test_15_acls_action_proto_port_and_legacy_warnings(self) -> None:
        data, lines = self.sample('08-acls-bad.hujson')
        self.assertEqual(len([f for f in Checker(data, lines, '').run() if f['severity'] == 'error']), 4)
        f = self.lint({'acls': [{'action': 'accept', 'users': ['x'], 'ports': ['192.0.2.1:80,443'], 'proto': '6'}]})
        self.assertEqual([x['severity'] for x in f], ['warning'] * 3)

    def test_16_tests_wildcards_cidr_ports_and_icmp(self) -> None:
        for d in ('tag:*:22', '192.0.2.0/24:22', '192.0.2.7:22,80', '192.0.2.7:0'):
            self.assertTrue(self.errors({'tests': [{'src': 'a@github', 'accept': [d]}]}, 'tests'))
        for port, severity in [('0', []), ('8', ['warning'])]:
            f = self.lint({'tagOwners': {'tag:web': ['x']}, 'tests': [{'src': 'a@github', 'proto': 'icmp', 'accept': ['tag:web:' + port]}]})
            self.assertEqual([x['severity'] for x in f], severity)

    def test_17_tests_missing_src_legacy_allow_and_undefined_refs(self) -> None:
        data, lines = self.sample('09-tests-bad.hujson')
        f = [x for x in Checker(data, lines, '').run() if x['check_id'] == 'tests']
        findings = {(x['severity'], x['message']) for x in f}
        self.assertIn(('error', "test entry is missing required non-empty string 'src'"), findings)
        self.assertIn(('warning', "test key 'allow' is legacy; use 'accept'"), findings)
        self.assertIn(('error', 'test references undefined host alias missing-box'), findings)
        self.assertIn(('error', 'test references undefined group group:missing'), findings)

    def test_18_sshtests_required_fields_and_undefined_refs(self) -> None:
        self.assertEqual(len(self.errors({'sshTests': [{}, {'src': 'a@github', 'dst': ['tag:missing']}]}, 'tests')), 3)
        self.assertFalse(self.errors({'sshTests': [{'src': 'a@github', 'dst': ['a@github'], 'accept': ['a'], 'check': ['a'], 'deny': ['b']}]}, 'tests'))

    def test_19_ssh_dst_action_and_tagged_check(self) -> None:
        data, lines = self.sample('11-ssh-bad.hujson')
        self.assertEqual(len([f for f in Checker(data, lines, '').run() if f['severity'] == 'error']), 6)
        self.assertFalse(self.errors({'ssh': [{'action': 'accept', 'src': ['a@github'], 'dst': ['a@github'], 'users': ['a']}]}, 'ssh'))
        self.assertTrue(self.errors({'ssh': [{'action': 'deny', 'src': [], 'dst': [], 'users': []}]}, 'ssh'))

    def test_20_ssh_checkperiod_and_nonroot_warning(self) -> None:
        for value, expected in [('169h', ['info', 'error']), ('30s', ['info', 'error']), ('168h', ['info']), ('always', ['info', 'warning'])]:
            f = self.lint({'ssh': [{'action': 'check', 'src': [], 'dst': [], 'users': [], 'checkPeriod': value}]})
            self.assertEqual([x['severity'] for x in f], expected)
        data, lines = self.sample('05-warnings-only.hujson')
        self.assertEqual([x['severity'] for x in Checker(data, lines, '').run() if x['check_id'] == 'ssh'], ['info', 'warning', 'warning'])

    def test_21_cli_modes_and_error_handling(self) -> None:
        for args, code in [(['samples/01-clean.hujson'], 0), (['--json', 'samples/03-names-bad.hujson'], 1), (['samples/14-invalid-syntax.hujson'], 2), (['missing'], 2), ([], 2), (['--bogus'], 2), (['--json', '--json'], 2), (['--json'], 2)]:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(main(args), code)
            if args == ['samples/01-clean.hujson']:
                self.assertEqual(out.getvalue(), '')
                self.assertEqual(err.getvalue(), '')
            if args == ['--json', 'samples/03-names-bad.hujson']:
                self.assertEqual(json.loads(out.getvalue())['summary']['errors'], 8)
            if not args or args in (['--bogus'], ['--json', '--json'], ['--json']):
                self.assertEqual(err.getvalue(), 'error: expected [--json] FILE...\n')

    def test_22_missing_acl_and_ssh_required_fields(self) -> None:
        self.assertEqual(len(self.errors({'acls': [{}]}, 'grants-acls')), 3)
        self.assertEqual(len(self.errors({'ssh': [{}]}, 'ssh')), 4)

    def test_23_ssh_dst_ip_host_and_self_src_validation(self) -> None:
        cases = [
            ('192.0.2.1', ['a@github'], 'accept', 'SSH dst 192.0.2.1 must be a tag, autogroup:self, or the same single user'),
            ('host', ['a@github'], 'accept', 'SSH dst host must be a tag, autogroup:self, or the same single user'),
            ('autogroup:self', ['tag:ci'], 'accept', 'SSH dst autogroup:self requires user sources'),
            ('tag:ci', ['autogroup:tagged'], 'check', 'SSH check rule cannot have tagged source autogroup:tagged'),
        ]
        for dst, src, action, message in cases:
            policy = {'tagOwners': {'tag:ci': ['a@github']}, 'ssh': [{'action': action, 'src': src, 'dst': [dst], 'users': []}]}
            findings = self.errors(policy, 'ssh')
            self.assertIn(message, [x['message'] for x in findings])

    def test_24_main_cli_reads_sys_argv(self) -> None:
        for argv, code in [(['tailnet-policy-check', 'samples/01-clean.hujson'], 0), (['tailnet-policy-check', 'samples/03-names-bad.hujson'], 1), (['tailnet-policy-check'], 2)]:
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(sys, 'argv', argv), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(main_cli(), code)
