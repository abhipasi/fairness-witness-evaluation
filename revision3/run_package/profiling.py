"""Single-threaded verifier instrumentation, restoring all hooks on exit.

Exclusive timing prevents nested canonical JSON work from being counted twice.
JSON/canonicalization and hex conversion are separated. Other integer/byte
conversions and general hashing remain in 'other'. Instrumentation overhead
is exposed by paired uninstrumented measurements, not subtracted speculatively.
"""
import contextlib
import functools
import sys
import time
from collections import defaultdict
import configuration
import authenticated
import consensus_v3
from production_vdf import ResearchWesolowskiVDF

class Profile:
    def __init__(self):
        self.ns = defaultdict(int); self.count = defaultdict(int); self.stack = []; self.undo = []

    def wrap(self, category, fn, label=None):
        @functools.wraps(fn)
        def wrapped(*args, **kwargs):
            frame = [time.perf_counter_ns(), 0]; self.stack.append(frame)
            try: return fn(*args, **kwargs)
            finally:
                elapsed = time.perf_counter_ns()-frame[0]; self.stack.pop()
                self.ns[category] += elapsed-frame[1]; self.count[category] += 1
                if label: self.count[label] += 1  # call count only; time stays in its category
                if self.stack: self.stack[-1][1] += elapsed
        return wrapped

    def patch(self, obj, name, value):
        self.undo.append((obj, name, getattr(obj, name))); setattr(obj, name, value)

    def __enter__(self):
        if sys.getprofile() is not None: raise RuntimeError('run verifier profiling without another active profiler')
        self.start = time.perf_counter_ns()
        canonical = consensus_v3.canonical
        wrapped_canonical = self.wrap('json_serialization', canonical)
        for module in list(sys.modules.values()):
            if module is not None and getattr(module, 'canonical', None) is canonical:
                self.patch(module, 'canonical', wrapped_canonical)
        decode = authenticated.decode
        wrapped_decode = self.wrap('json_serialization', decode, label='json_decode')
        # Modules that did `from authenticated import decode` hold their own alias; wrap them all.
        for module in list(sys.modules.values()):
            if module is not None and getattr(module, 'decode', None) is decode:
                self.patch(module, 'decode', wrapped_decode)
        self.patch(ResearchWesolowskiVDF, 'verify_protocol', self.wrap('vdf_verification', ResearchWesolowskiVDF.verify_protocol))
        public_class = consensus_v3.Ed25519PublicKey
        profile = self
        class TimedPublicKey:
            @staticmethod
            def from_public_bytes(raw):
                original = public_class.from_public_bytes(raw)
                class Key:
                    verify = staticmethod(profile.wrap('signature_verification', original.verify))
                return Key()
        # Full linked-v3 verification checks both value and certificate signatures here.
        self.patch(consensus_v3, 'Ed25519PublicKey', TimedPublicKey)
        self.started = time.perf_counter_ns()
        sys.setprofile(self.c_profile)
        return self

    def c_profile(self, frame, event, function):
        if event not in ('c_call','c_return','c_exception'): return
        if getattr(function, '__name__', None) not in ('hex','fromhex'): return
        if event == 'c_call':
            self.stack.append([time.perf_counter_ns(), 0])
        else:
            started, children = self.stack.pop()
            elapsed = time.perf_counter_ns()-started
            self.ns['hex_serialization'] += elapsed-children
            self.count['hex_serialization'] += 1
            if self.stack: self.stack[-1][1] += elapsed

    def __exit__(self, *exc):
        sys.setprofile(None)
        self.total_ns = time.perf_counter_ns()-self.started
        for obj, name, original in reversed(self.undo): setattr(obj, name, original)
        self.ns['other'] = self.total_ns-sum(self.ns.values())
        if self.ns['other'] < 0: raise RuntimeError('instrumentation double counted time')

    def result(self):
        return {'total_ms': self.total_ns/1e6, 'exclusive_ms': {k:v/1e6 for k,v in self.ns.items()},
                'calls': dict(self.count)}
