import json
import sys
from typing import List
from .core import Checker, InputError, parse


def main(args: List[str]) -> int:
    if not args or args.count('--json') > 1 or any(not x or (x.startswith('-') and x != '--json') for x in args):
        print('error: expected [--json] FILE...', file=sys.stderr)
        return 2
    files = [x for x in args if x != '--json']
    if not files:
        print('error: expected [--json] FILE...', file=sys.stderr)
        return 2
    findings = []
    for path in files:
        try:
            with open(path, 'rb') as f:
                raw = f.read(10485761)
            if len(raw) > 10485760:
                raise InputError('file exceeds 10485760 bytes')
            try:
                data, lines = parse(raw.decode('utf-8'))
            except UnicodeDecodeError:
                raise InputError('file is not UTF-8')
            findings.extend(Checker(data, lines, path).run())
        except (OSError, InputError) as e:
            print('error: %s: %s' % (path, e), file=sys.stderr)
            return 2
    summary = {s + 's': sum(f['severity'] == s for f in findings) for s in ('error', 'warning', 'info')}
    if '--json' in args:
        print(json.dumps(dict(files=files, findings=findings, summary=summary), indent=2, sort_keys=True))
    else:
        for f in findings:
            print('{file}:{line} {check_id} {severity}: {message} [{rule}]'.format(**f))
    return 1 if summary['errors'] else 0


def main_cli() -> int:
    return main(sys.argv[1:])


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
