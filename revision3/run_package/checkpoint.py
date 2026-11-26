"""Externally pinned checkpoint bootstrap. Omitted history is trusted, not proved.

Only a caller who has verified a prefix may publish its checkpoint pin. A pin
obtained from the same untrusted bundle is NOT a trust anchor. Replay/rollback
protection requires the caller's independently stored minimum height.
"""
import configuration
from authenticated import decode, digest, load_anchor, unhex, canonical
from consensus_v3 import fields, integer
from admission import require

def checkpoint_from_verified_history(anchor, anchor_pin, vdf, history):
    require(type(history) is list and history, 'nonempty verified prefix required')
    chain = load_anchor(anchor, anchor_pin, vdf)
    for record in history: chain._accept(record, False)
    raw = canonical({'version': 1, 'anchor_pin': anchor_pin, 'height': chain.round,
                     'next_input': chain.previous.hex(), 'descriptor': chain.descriptor.hex(),
                     'final_digest': history[-1]['final']['fc']['digest']})
    return raw, digest(raw)

def bootstrap(anchor, anchor_pin, checkpoint_raw, checkpoint_pin, vdf, minimum_height):
    unhex(checkpoint_pin, 32)
    require(digest(checkpoint_raw) == checkpoint_pin, 'external checkpoint pin')
    obj = decode(checkpoint_raw)
    fields(obj, 'version anchor_pin height next_input descriptor final_digest')
    require(type(obj['version']) is int and obj['version'] == 1, 'checkpoint version')
    integer(minimum_height, 1)
    integer(obj['height'], 1)
    require(obj['height'] >= minimum_height, 'checkpoint rollback below caller floor')
    require(obj['anchor_pin'] == anchor_pin, 'checkpoint anchor binding')
    chain = load_anchor(anchor, anchor_pin, vdf)
    require(obj['descriptor'] == chain.descriptor.hex(), 'checkpoint descriptor binding')
    unhex(obj['final_digest'], 32)
    chain.round = obj['height']
    chain.previous = unhex(obj['next_input'], 32)
    return chain, obj['final_digest']

def verify_suffix(anchor, anchor_pin, checkpoint_raw, checkpoint_pin, suffix_raw,
                  vdf, expected_round, minimum_height):
    integer(expected_round)
    chain, last_digest = bootstrap(anchor, anchor_pin, checkpoint_raw, checkpoint_pin, vdf, minimum_height)
    suffix = decode(suffix_raw)
    require(type(suffix) is list and 1 <= len(suffix) <= 4096, 'nonempty bounded suffix required')
    require(chain.round+len(suffix) == expected_round+1, 'checkpoint/suffix coverage')
    for record in suffix:
        chain._accept(record, False); last_digest = record['final']['fc']['digest']
    return {'accepted': True, 'round': expected_round, 'height': chain.round,
            'next_input': chain.previous.hex(), 'final_digest': last_digest,
            'snapshot': chain.snapshot.commitment.hex()}
