"""V3 full-snapshot genesis authentication and complete finalized-history bundles.

FCs are the checkpoint certificates. No v2 checkpoint signatures or decoder.
The external genesis pin is trusted separately from the supplied bundle.
"""
import hashlib,json,struct,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'code'))
from consensus_v3 import canonical,fields,integer
from admission import require
from leader_selection import StakeSnapshot
from linked import Chain

MAGIC=b'FWV3\x01'
MAX_BYTES=64*1024*1024
MAX_ROUNDS=4096

def digest(raw):return hashlib.sha256(raw).hexdigest()

def decode(raw):
    require(type(raw) is bytes and 0<len(raw)<=MAX_BYTES,'JSON size/type')
    def pairs(items):
        d={}
        for k,v in items:
            require(k not in d,'duplicate JSON key');d[k]=v
        return d
    def bad(value):raise ValueError('nonfinite JSON')
    obj=json.loads(raw,object_pairs_hook=pairs,parse_constant=bad)
    require(canonical(obj)==raw,'noncanonical JSON')
    return obj

def unhex(value,size):
    require(type(value) is str and len(value)==2*size,'hex width/type')
    b=bytes.fromhex(value);require(b.hex()==value,'canonical hex');return b

def anchor_for(genesis,snapshot):
    entries=[{**snapshot.validator(i),'public_key':snapshot.validator(i)['public_key'].hex()} for i in range(snapshot.n)]
    return canonical({'version':3,'genesis':genesis,'validators':entries})

def load_anchor(raw,external_pin,vdf,path=None):
    unhex(external_pin,32)
    require(digest(raw)==external_pin,'external genesis pin')
    a=decode(raw);fields(a,'version genesis validators')
    require(type(a['version']) is int and a['version']==3,'anchor version')
    g=a['genesis'];fields(g,'version chain seed snapshot T f modulus')
    require(type(g['version']) is int and g['version']==3,'genesis version')
    require(type(a['validators']) is list and 1<=len(a['validators'])<=4096,'snapshot size')
    entries=[]
    for row in a['validators']:
        fields(row,'validator_id public_key stake')
        entries.append({'validator_id':integer(row['validator_id']),'public_key':unhex(row['public_key'],32),
            'stake':integer(row['stake'],0,2**64-1)})
    require([r['validator_id'] for r in entries]==sorted(set(r['validator_id'] for r in entries)),'snapshot order/IDs')
    require(len({r['public_key'] for r in entries})==len(entries),'duplicate public keys')
    snap=StakeSnapshot(entries)
    require(snap.commitment.hex()==g['snapshot'],'stake commitment')
    unhex(g['snapshot'],32);unhex(g['modulus'],32)
    require(g['modulus']==vdf.params_hash,'modulus pin')
    require(type(g['chain']) is str and len(g['chain'])%2==0,'chain encoding')
    chain=unhex(g['chain'],len(g['chain'])//2)
    # Core constructor enforces chain length, seed size and fixed T/f policies.
    return Chain(snap,vdf,chain,unhex(g['seed'],32),g['T'],g['f'],path)

def pack(anchor_raw,history):
    require(type(history) is list and 1<=len(history)<=MAX_ROUNDS,'history length')
    decode(anchor_raw)
    body=canonical(history)
    require(13+len(anchor_raw)+len(body)<=MAX_BYTES,'bundle size')
    return MAGIC+struct.pack('>I',len(anchor_raw))+anchor_raw+struct.pack('>I',len(body))+body

def unpack(raw):
    require(type(raw) is bytes and 13<=len(raw)<=MAX_BYTES and raw[:5]==MAGIC,'v3 framing')
    n=struct.unpack('>I',raw[5:9])[0];end=9+n
    require(end+4<=len(raw),'truncated anchor')
    length=struct.unpack('>I',raw[end:end+4])[0]
    require(end+4+length==len(raw),'trailing/truncated history')
    anchor=raw[9:end];history=decode(raw[end+4:])
    require(type(history) is list and 1<=len(history)<=MAX_ROUNDS,'history length')
    return anchor,history

def verify_bundle(raw,external_pin,vdf,expected_round):
    integer(expected_round,0,MAX_ROUNDS-1)
    anchor,history=unpack(raw)
    require(len(history)==expected_round+1,'requested round/history coverage')
    c=load_anchor(anchor,external_pin,vdf)
    for record in history:c._accept(record,False)
    return {'accepted':True,'round':expected_round,'height':c.round,'next_input':c.previous.hex(),
        'final_digest':history[-1]['final']['fc']['digest'],'snapshot':c.snapshot.commitment.hex()}

class PersistentClient:
    """FC-backed fixed-epoch checkpoint head; inherits fail-closed chain journal.

    Not secure against deletion/rollback of disk state. Anchor pin is external.
    """
    def __init__(self,anchor,external_pin,vdf,path):
        self.chain=load_anchor(anchor,external_pin,vdf,path)
    def accept(self,record):
        self.chain._accept(record,True)
        return self.chain.round
    def close(self):self.chain.close()
