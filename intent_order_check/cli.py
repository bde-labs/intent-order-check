"""Command line interface."""
import argparse
import json
import sys
from .checker import check_order
from .schema import SchemaError

def main() -> int:
    parser=argparse.ArgumentParser(description='Check a synthetic resolved intent order offline.',allow_abbrev=False)
    parser.add_argument('file'); args=parser.parse_args()
    def reject_constant(value): raise ValueError('invalid JSON constant: '+value)
    try:
        with open(args.file, encoding='utf-8') as source: order=json.load(source,parse_constant=reject_constant)
        findings, plan=check_order(order)
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        print(f'{args.file}: {exc}',file=sys.stderr); return 2
    for path, phase, severity, message in findings: print(f'{args.file}: {path} {phase} {severity}: {message}')
    if plan is not None: print('plan:' + (' ' + ' '.join(plan) if plan else ''))
    return 1 if any(f[2]=='error' for f in findings) else 0
