import ipaddress
import json
from typing import Any, Dict, List, Tuple


class InputError(Exception):
    pass


def parse(text: str) -> Tuple[Dict[str, Any], Dict[Tuple[Any, ...], int]]:
    if text.startswith('\ufeff'):
        text = text[1:]
    text = text.replace('\r\n', '\n').replace('\r', '\n')
    chars = list(text)
    i = 0
    string = False
    while i < len(chars):
        if string:
            if chars[i] == '\\':
                i += 2
                continue
            if chars[i] == '"':
                string = False
        elif chars[i] == '"':
            string = True
        elif chars[i:i + 2] == ['/', '/']:
            while i < len(chars) and chars[i] != '\n':
                chars[i] = ' '
                i += 1
            continue
        elif chars[i:i + 2] == ['/', '*']:
            chars[i:i + 2] = [' ', ' ']
            i += 2
            while i < len(chars) and chars[i:i + 2] != ['*', '/']:
                if chars[i] != '\n':
                    chars[i] = ' '
                i += 1
            if i >= len(chars):
                raise InputError('unterminated block comment')
            chars[i:i + 2] = [' ', ' ']
            i += 2
            continue
        i += 1
    string = False
    i = 0
    while i < len(chars):
        if string:
            if chars[i] == '\\':
                i += 2
                continue
            if chars[i] == '"':
                string = False
        elif chars[i] == '"':
            string = True
        elif chars[i] == ',':
            j = i + 1
            while j < len(chars) and chars[j] in ' \t\n':
                j += 1
            if j < len(chars) and chars[j] in '}]':
                chars[i] = ' '
        i += 1
    cleaned = ''.join(chars)
    def invalid_constant(value: str) -> Any:
        raise ValueError(value)
    try:
        data = json.loads(cleaned, parse_constant=invalid_constant)
    except json.JSONDecodeError as e:
        raise InputError('invalid JSON at line %d' % e.lineno)
    except ValueError as e:
        token = str(e)
        in_string = False
        pos = 0
        while pos < len(cleaned):
            if in_string and cleaned[pos] == '\\':
                pos += 2
                continue
            if cleaned[pos] == '"':
                in_string = not in_string
            elif not in_string and cleaned.startswith(token, pos):
                raise InputError('invalid JSON at line %d' % (cleaned.count('\n', 0, pos) + 1))
            pos += 1
        raise InputError('invalid JSON at line 1')
    if not isinstance(data, dict):
        raise InputError('JSON root must be an object')
    lines = {}  # type: Dict[Tuple[Any, ...], int]
    decoder = json.JSONDecoder()
    line = 1

    def skip(pos: int, separators: str) -> int:
        nonlocal line
        while pos < len(cleaned) and (cleaned[pos].isspace() or cleaned[pos] in separators):
            if cleaned[pos] == '\n':
                line += 1
            pos += 1
        return pos

    def locate(pos: int, path: Tuple[Any, ...]) -> int:
        pos = skip(pos, '')
        lines[path] = line
        if cleaned[pos] == '{':
            pos += 1
            while True:
                pos = skip(pos, ',')
                if cleaned[pos] == '}':
                    return pos + 1
                key, end = decoder.raw_decode(cleaned, pos)
                lines[path + ('@' + key,)] = line
                pos = end
                pos = skip(pos, ':')
                pos = locate(pos, path + (key,))
        if cleaned[pos] == '[':
            pos += 1
            index = 0
            while True:
                pos = skip(pos, ',')
                if cleaned[pos] == ']':
                    return pos + 1
                pos = locate(pos, path + (index,))
                index += 1
        return decoder.raw_decode(cleaned, pos)[1]
    locate(0, ())
    return data, lines


def valid_tag(s: str) -> bool:
    t = s[4:]
    letters = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'
    return bool(t) and t[0] in letters and all(c in letters + '0123456789-' for c in t)


def strings(v: Any) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def uint(s: str, low: int, high: int) -> bool:
    return bool(s) and len(s) <= len(str(high)) and all(c in '0123456789' for c in s) and (s == '0' or s[0] != '0') and low <= int(s) <= high


def ports(s: str) -> bool:
    if s == '*':
        return True
    parts = s.split('-')
    return (len(parts) == 1 and uint(parts[0], 1, 65535)) or (len(parts) == 2 and uint(parts[0], 1, 65535) and uint(parts[1], 1, 65535) and int(parts[0]) <= int(parts[1]))


def split_host(s: str) -> Tuple[str, str]:
    if ':' not in s:
        return s, ''
    h, p = s.rsplit(':', 1)
    return h.strip('[]'), p


class Checker:
    def __init__(self, data: Dict[str, Any], lines: Dict[Tuple[Any, ...], int], file: str) -> None:
        self.data, self.lines, self.file = data, lines, file
        self.findings = []  # type: List[Dict[str, Any]]
        self.kind = ''

    def add(self, path: Tuple[Any, ...], severity: str, message: str, rule: str) -> None:
        while path not in self.lines and path:
            path = path[:-1]
        self.findings.append(dict(file=self.file, line=self.lines.get(path, 1), check_id=self.kind, severity=severity, message=message, rule=rule))

    def array(self, obj: Dict[str, Any], key: str, path: Tuple[Any, ...], label: str) -> List[str]:
        value = obj.get(key)
        if not strings(value):
            self.add(path + (key,), 'error', "%s '%s' must be an array of strings" % (label, key), '%s: %s is required' % (label, key))
            return []
        return value

    def sections(self, name: str) -> List[Any]:
        value = self.data.get(name, [])
        if not isinstance(value, list):
            self.add((name,), 'error', '%s must be an array of objects' % name, '%s: array of objects' % name)
            return []
        for i, item in enumerate(value):
            if not isinstance(item, dict):
                self.add((name, i), 'error', '%s entry must be an object' % name, '%s: array of objects' % name)
        return value

    def names(self) -> None:
        self.kind = 'names-autogroups'
        maps = {}  # type: Dict[str, Dict[str, Any]]
        for name in ('groups', 'tagOwners', 'postures', 'hosts'):
            value = self.data.get(name, {})
            if not isinstance(value, dict):
                self.add((name,), 'error', name + ' must be an object', name + ': must be an object')
                value = {}
            maps[name] = value
        tags = {k for k in maps['tagOwners'] if k.startswith('tag:') and valid_tag(k)}
        for k, v in maps['groups'].items():
            p = ('groups', '@' + k)
            if not k.startswith('group:') or len(k) == 6:
                self.add(p, 'error', "groups key %s must start with 'group:'" % k, 'Groups: names must start with group:')
            if not strings(v):
                self.add(('groups', k), 'error', 'group %s must be an array of strings' % k, 'Groups: members must be strings')
            else:
                for i, m in enumerate(v):
                    if m.startswith('group:'):
                        self.add(('groups', k, i), 'error', 'group %s cannot contain another group (%s)' % (k, m), 'Groups: groups cannot contain other groups')
        for k, v in maps['tagOwners'].items():
            p = ('tagOwners', '@' + k)
            if not k.startswith('tag:'):
                self.add(p, 'error', "tagOwners key %s must start with 'tag:'" % k, 'tagOwners: keys must start with tag:')
            elif not valid_tag(k):
                self.bad_tag(k, p)
            if not strings(v):
                self.add(('tagOwners', k), 'error', 'tagOwners entry %s must be an array of strings' % k, 'tagOwners: owners must be strings')
            elif not v:
                self.add(('tagOwners', k), 'warning', 'tagOwners entry %s is empty (same as autogroup:admin)' % k, 'tagOwners: empty list means autogroup:admin')
        for k in maps['postures']:
            if not k.startswith('posture:') or len(k) == 8:
                self.add(('postures', '@' + k), 'error', "postures key %s must start with 'posture:'" % k, 'Postures: keys must start with posture:')
        for k in maps['hosts']:
            if '@' in k:
                self.add(('hosts', '@' + k), 'error', "host alias %s cannot contain '@'" % k, "Hosts: host aliases cannot contain '@'")
        members = []  # type: List[Tuple[Any, ...]]
        member = False
        def walk(v: Any, p: Tuple[Any, ...], field: str, section: str) -> None:
            nonlocal member
            if isinstance(v, dict):
                for k, x in v.items():
                    walk(x, p + (k,), k, section)
            elif isinstance(v, list):
                for i, x in enumerate(v):
                    walk(x, p + (i,), field, section)
            elif isinstance(v, str):
                s = v
                if s.startswith('tag:') and ((section == 'acls' and field in ('dst', 'ports')) or (section == 'ssh' and field == 'dst') or (section == 'tests' and field in ('accept', 'deny', 'allow'))):
                    if s.count(':') > 1:
                        s = s.rsplit(':', 1)[0]
                if section != 'sshTests' and s.startswith('tag:') and '*' not in s:
                    if not valid_tag(s):
                        self.bad_tag(s, p)
                    elif s not in tags:
                        self.add(p, 'error', 'tag %s is used but not defined in tagOwners' % s, 'tagOwners: tags must be defined before use')
                if v == 'autogroup:self' and field != 'dst':
                    self.add(p, 'error', 'autogroup:self is only allowed in dst', 'Autogroups: autogroup:self as a dst only')
                if v == 'autogroup:member':
                    member = True
                if v == 'autogroup:members':
                    members.append(p)
                if v.startswith(('user:', 'localpart:')):
                    part = v.split(':', 1)[1]
                    local, sep, domain = part.partition('@')
                    if '*' in local and local != '*':
                        self.add(p, 'error', 'domain autogroup %s cannot use arbitrary wildcards in local part' % v, 'Autogroups: no arbitrary wildcard in domain autogroup')
                    elif local != '*' or not sep or not domain:
                        self.add(p, 'error', "domain autogroup %s must use '*' as local part" % v, 'Autogroups: domain autogroup syntax')
                    if domain.lower() == 'gmail.com':
                        self.add(p, 'error', 'domain autogroup %s uses a documented shared email domain (list is open-ended)' % v, 'Autogroups: domain must not be a known shared domain')
        for section in ('groups', 'tagOwners', 'grants', 'acls', 'ssh', 'tests', 'sshTests', 'autoApprovers'):
            if section in self.data:
                walk(self.data[section], (section,), section, section)
            if section in ('grants', 'acls', 'ssh') and isinstance(self.data.get(section), list):
                for i, rule in enumerate(self.data[section]):
                    if isinstance(rule, dict):
                        vals = [x for v in rule.values() if isinstance(v, list) for x in v if isinstance(x, str)]
                        if 'autogroup:self' in vals and 'autogroup:tagged' in vals:
                            self.add((section, i), 'error', 'cannot combine autogroup:self with autogroup:tagged in the same rule', 'Autogroups: cannot use autogroup:self with autogroup:tagged')
        if members:
            if member:
                self.add(members[0], 'error', 'cannot use both autogroup:member and autogroup:members in the same policy file', 'Autogroups: cannot mix autogroup:member and autogroup:members')
            else:
                self.add(members[0], 'warning', 'autogroup:members is legacy; prefer autogroup:member', 'Autogroups: autogroup:members is legacy')

    def bad_tag(self, s: str, p: Tuple[Any, ...]) -> None:
        self.add(p, 'error', "invalid tag name %s: after 'tag:' must start with a letter and use ASCII letters, digits, and dashes only" % s, 'Tags: naming syntax')

    def grants(self) -> None:
        self.kind = 'grants-acls'
        aliases = ('igmp', 'ipv4', 'ip-in-ip', 'tcp', 'egp', 'igp', 'udp', 'gre', 'esp', 'ah', 'sctp')
        for i, obj in enumerate(self.sections('grants')):
            if not isinstance(obj, dict):
                continue
            p = ('grants', i)
            self.array(obj, 'src', p, 'grant')
            self.array(obj, 'dst', p, 'grant')
            if 'ip' not in obj and 'app' not in obj:
                self.add(p, 'error', "grant must include 'ip', 'app', or both", 'Grants: must include ip or app')
            if 'ip' in obj:
                for j, s in enumerate(self.array(obj, 'ip', p, 'grant')):
                    q = p + ('ip', j)
                    parts = s.split(':')
                    port = parts[-1]
                    if len(parts) > 2 or not ports(port):
                        self.add(q, 'error', 'invalid port specifier in grant ip selector %s' % s, 'Grants ip: port must be *, 1-65535, or start-end')
                    if len(parts) == 2:
                        proto = parts[0]
                        if proto and all(c in '0123456789' for c in proto):
                            if not uint(proto, 1, 255):
                                self.add(q, 'error', 'invalid IANA protocol number in grant ip selector %s (must be 1 to 255)' % s, 'Grants ip: IANA protocol 1 to 255')
                        elif proto not in aliases + ('icmp',):
                            if proto and proto[0] in 'abcdefghijklmnopqrstuvwxyz' and all(c in 'abcdefghijklmnopqrstuvwxyz0123456789-' for c in proto):
                                self.add(q, 'warning', 'protocol %s in grant ip selector %s is not an IANA number or documented common alias' % (proto, s), 'Grants ip: common protocol aliases table')
                            else:
                                self.add(q, 'error', 'invalid protocol in grant ip selector %s' % s, 'Grants ip: protocol syntax')
            if 'app' in obj:
                app = obj['app']
                if not isinstance(app, dict):
                    self.add(p + ('app',), 'error', 'grant app must be an object', 'Grants: app must be an object')
                else:
                    for k, v in app.items():
                        domain, sep, cap = k.partition('/')
                        labels = domain.split('.')
                        chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-'
                        if not sep or len(labels) < 2 or any(not x or x[0] == '-' or x[-1] == '-' or any(c not in chars for c in x) for x in labels) or not cap or any(ord(c) < 33 or ord(c) > 126 for c in cap):
                            self.add(p + ('app', '@' + k), 'error', 'grant app key %s must have form <domain>/<capability>' % k, 'Grants: app capability key format')
                        if not isinstance(v, list) or any(not isinstance(x, dict) for x in v):
                            self.add(p + ('app', k), 'error', 'grant app value for %s must be an array of JSON objects' % k, 'Grants: app capability value is array of objects')
        if 'acls' in self.data:
            self.add(('acls',), 'warning', 'acls section is legacy; docs recommend grants for new policy configurations', 'ACLs: docs recommend grants')
        for i, obj in enumerate(self.sections('acls')):
            if not isinstance(obj, dict):
                continue
            p = ('acls', i)
            for old, new in (('users', 'src'), ('ports', 'dst')):
                if old in obj:
                    self.add(p + ('@' + old,), 'warning', "ACL key '%s' is legacy; use '%s'" % (old, new), 'ACLs: legacy %s key' % old)
            if obj.get('action') != 'accept':
                self.add(p + ('action',), 'error', "ACL action must be 'accept'", 'ACLs: action can only be accept')
            self.array(obj, 'src' if 'src' in obj or 'users' not in obj else 'users', p, 'ACL')
            dstkey = 'dst' if 'dst' in obj or 'ports' not in obj else 'ports'
            dst = self.array(obj, dstkey, p, 'ACL')
            proto = obj.get('proto')
            valid = isinstance(proto, str) and (proto in aliases or uint(proto, 1, 255))
            if 'proto' in obj and not valid:
                self.add(p + ('proto',), 'error', 'ACL proto %s is not an IANA number 1-255 or documented ACL named alias' % proto, 'ACLs: proto supported named aliases')
            for j, d in enumerate(dst):
                h, port = split_host(d)
                q = p + (dstkey, j)
                if not h or not port or not all(ports(x) for x in port.split(',')):
                    self.add(q, 'error', 'ACL dst %s is not in <host>:<ports> form' % d, 'ACLs: dst format <host>:<ports>')
                elif valid and proto not in ('tcp', 'udp', 'sctp', '6', '17', '132') and port != '*':
                    self.add(q, 'error', "ACL proto %s only supports '*' as the protocol port (got %s)" % (proto, port), "ACLs: All other protocols only support '*' as the protocol port")

    def reference(self, s: str, p: Tuple[Any, ...], ssh: bool = False) -> None:
        group = self.data.get('groups', {})
        tags = self.data.get('tagOwners', {})
        hosts = self.data.get('hosts', {})
        if s.startswith('group:'):
            if not isinstance(group, dict) or s not in group:
                self.add(p, 'error', '%s references undefined group %s' % ('sshTests' if ssh else 'test', s), 'Tests: group must be defined in groups')
        elif s.startswith('tag:'):
            if ssh and (not isinstance(tags, dict) or s not in tags):
                self.add(p, 'error', 'sshTests references undefined tag %s' % s, 'tagOwners: tags must be defined before use')
        elif not s.startswith(('autogroup:', 'user:', 'localpart:')) and '@' not in s:
            try:
                ipaddress.ip_address(s.strip('[]'))
            except ValueError:
                if not isinstance(hosts, dict) or s not in hosts:
                    self.add(p, 'error', '%s references undefined host alias %s' % ('sshTests' if ssh else 'test', s), 'Tests: host alias must be defined in hosts')

    def tests(self) -> None:
        self.kind = 'tests'
        for i, obj in enumerate(self.sections('tests')):
            if not isinstance(obj, dict):
                continue
            p = ('tests', i)
            src = obj.get('src')
            if not isinstance(src, str) or not src:
                self.add(p + ('src',), 'error', "test entry is missing required non-empty string 'src'", 'Tests: src is required')
            else:
                if '*' in src:
                    self.add(p + ('src',), 'error', "test src %s cannot contain '*'" % src, 'Tests: src does not support * wildcards')
                self.reference(src, p + ('src',))
            if 'allow' in obj:
                self.add(p + ('@allow',), 'warning', "test key 'allow' is legacy; use 'accept'", 'Tests: legacy allow key')
            for key in ('accept', 'deny', 'allow'):
                if key not in obj:
                    continue
                for j, d in enumerate(self.array(obj, key, p, 'test')):
                    q = p + (key, j)
                    if '*' in d:
                        self.add(q, 'error', "test destination %s cannot contain '*'" % d, 'Tests: destinations do not support * wildcards')
                    h, port = split_host(d)
                    if not port:
                        self.add(q, 'error', 'test destination %s must include a port' % d, 'Tests: destination requires one numeric port')
                        continue
                    if '/' in h:
                        self.add(q, 'error', 'test destination %s cannot use CIDR notation' % d, 'Tests: cannot use CIDR (subnet) notation')
                    icmp = isinstance(obj.get('proto'), str) and obj['proto'].lower() == 'icmp'
                    if not uint(port, 0 if icmp else 1, 65535):
                        self.add(q, 'error', 'test destination %s must use a single numeric port (got %s)' % (d, port), 'Tests: destination requires one numeric port')
                    elif icmp and port != '0':
                        self.add(q, 'warning', 'ICMP test destination %s uses non-zero port %s; docs say to use port 0' % (d, port), 'Tests: ICMP uses port 0')
                    if '*' not in h and '/' not in h:
                        self.reference(h, q)
        for i, obj in enumerate(self.sections('sshTests')):
            if not isinstance(obj, dict):
                continue
            p = ('sshTests', i)
            src = obj.get('src')
            if not isinstance(src, str) or not src:
                self.add(p + ('src',), 'error', "sshTests entry is missing required non-empty string 'src'", 'SSH tests: src is required')
            else:
                self.reference(src, p + ('src',), True)
            dst = obj.get('dst')
            if not strings(dst) or not dst:
                self.add(p + ('dst',), 'error', "sshTests entry is missing required non-empty array 'dst'", 'SSH tests: dst is required')
            else:
                for j, d in enumerate(dst):
                    self.reference(d, p + ('dst', j), True)
            for key in ('accept', 'check', 'deny'):
                if key in obj:
                    self.array(obj, key, p, 'sshTests')

    def ssh(self) -> None:
        self.kind = 'ssh'
        for i, obj in enumerate(self.sections('ssh')):
            if not isinstance(obj, dict):
                continue
            p = ('ssh', i)
            action = obj.get('action')
            if action not in ('accept', 'check'):
                self.add(p + ('action',), 'error', "SSH action must be 'accept' or 'check'", 'SSH: action is accept or check')
            src = self.array(obj, 'src', p, 'SSH')
            dst = self.array(obj, 'dst', p, 'SSH')
            users = self.array(obj, 'users', p, 'SSH')
            for j, d in enumerate(dst):
                q = p + ('dst', j)
                if '*' in d:
                    self.add(q, 'error', "SSH dst cannot be '*' or contain a wildcard (%s)" % d, 'SSH dst: no *')
                    continue
                port = False
                try:
                    ipaddress.ip_address(d)
                except ValueError:
                    if d.startswith(('tag:', 'autogroup:')):
                        port = d.count(':') > 1
                    else:
                        port = ':' in d
                if port:
                    self.add(q, 'error', 'SSH dst %s cannot specify a port' % d, 'SSH dst: no port (SSH uses port 22)')
                    continue
                if d.startswith('tag:'):
                    continue
                if d == 'autogroup:self':
                    allowed = ('autogroup:member', 'autogroup:members', 'autogroup:admin', 'autogroup:owner', 'autogroup:it-admin', 'autogroup:network-admin', 'autogroup:billing-admin', 'autogroup:auditor')
                    if not all((('@' in s and ':' not in s) or s.startswith('group:') or (s.startswith('user:*@') and len(s) > 7) or s in allowed) for s in src):
                        self.add(q, 'error', 'SSH dst autogroup:self requires user sources', 'SSH dst: autogroup:self requires user sources')
                elif '@' in d and ':' not in d:
                    if src != [d]:
                        self.add(q, 'error', 'SSH dst user %s is only allowed when src is the same single user' % d, 'SSH dst: only tag, autogroup:self, or the same single user')
                else:
                    self.add(q, 'error', 'SSH dst %s must be a tag, autogroup:self, or the same single user' % d, 'SSH dst: only tag, autogroup:self, or the same single user')
            if action == 'check':
                for j, s in enumerate(src):
                    if s.startswith('tag:') or s == 'autogroup:tagged':
                        self.add(p + ('src', j), 'error', 'SSH check rule cannot have tagged source %s' % s, 'SSH: An SSH access rule from a tagged device cannot be in check mode')
            if 'checkPeriod' in obj:
                q = p + ('checkPeriod',)
                value = obj['checkPeriod']
                self.add(q, 'info', 'checkPeriod is documented as available on Premium and Enterprise plans only', 'SSH checkPeriod: Premium and Enterprise plans')
                if value == 'always':
                    self.add(q, 'warning', "SSH checkPeriod is 'always'; docs warn this can break automation that opens many connections", 'SSH checkPeriod: always warning')
                elif not duration(value):
                    self.add(q, 'error', "SSH checkPeriod %s must be between 1m and 168h, or 'always'" % value, 'SSH checkPeriod: 1m to 168h or always')
            if any(d.startswith('tag:') for d in dst) and 'autogroup:nonroot' in users:
                self.add(p + ('users',), 'warning', 'SSH rule pairs tagged dst with autogroup:nonroot; docs advise to "consider replacing autogroup:nonroot"', 'SSH: consider replacing autogroup:nonroot on tagged dst')

    def run(self) -> List[Dict[str, Any]]:
        self.names()
        self.grants()
        self.tests()
        self.ssh()
        return self.findings


def duration(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    units = {'h': 3600000000000, 'm': 60000000000, 's': 1000000000, 'ms': 1000000, 'us': 1000, 'ns': 1}
    i = 0
    total = 0
    while i < len(value):
        start = i
        while i < len(value) and value[i] in '0123456789':
            i += 1
        if start == i:
            return False
        if i - start > 15:
            return False
        number = int(value[start:i])
        if number <= 0:
            return False
        start = i
        while i < len(value) and value[i] in 'abcdefghijklmnopqrstuvwxyz':
            i += 1
        unit = value[start:i]
        if unit not in units:
            return False
        total += number * units[unit]
    return 60000000000 <= total <= 604800000000000
