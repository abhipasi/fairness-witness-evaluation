"""Byte breakdown of one 1,024-payload record (Section VII-E). Read-only."""
import json, sys
from pathlib import Path
line = open(Path(sys.argv[1])/'paired_main/b00_paced/hosts/virginia1/chain.jsonl').readlines()[30]
r = json.loads(line); enc = lambda o: len(json.dumps(o, separators=(',', ':')))
print('record', len(line.rstrip('\n')), 'body', enc(r['final']['proposal']['value']['body']), 'fc', enc(r['final']['fc']),
      'pc', enc(r['final']['pc']), 'y', enc(r['y']), 'pi', enc(r['pi']))
