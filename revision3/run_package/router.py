"""Bounded routing outside consensus; invalid envelopes never reach the journal."""
from collections import OrderedDict, defaultdict, deque
import queue
from configuration import N
from consensus_v3 import canonical, MAX_WIRE

FUTURE_BYTES_LIMIT = 64*1024*1024
FUTURE_ROUNDS_AHEAD = 8
KINDS = frozenset(('PROPOSAL', 'PREPARE', 'COMMIT', 'PC', 'FC', 'TIMEOUT', 'NEW_VIEW', 'FETCH'))

class Router:
    def __init__(self, index, transport, event=lambda *a, **kw: None):
        self.index, self.transport, self.event = index, transport, event
        self.finals = OrderedDict()
        self.future = defaultdict(deque)
        self.buffer_bytes = 0
        self.rejected = 0

    def emit(self, r, kind, payload, destinations):
        for dest in destinations:
            self.transport.send(dest, {'sender': self.index, 'round': r, 'type': kind, 'payload': payload})

    def remember_final(self, r, final):
        self.finals[r] = final
        while len(self.finals) > 16: self.finals.popitem(last=False)

    def reject(self, reason):
        self.rejected += 1
        self.event('envelope_rejected', reason=reason)

    def accept(self, m, current):
        # Free queued past rounds when catch-up or advancement changes current.
        for r in list(self.future):
            if r < current:
                self.buffer_bytes -= sum(size for _, size in self.future.pop(r))
        if type(m) is not dict or set(m) != {'sender','round','type','payload'}:
            return self.reject('fields')
        sender, r, kind = m['sender'], m['round'], m['type']
        if (type(sender) is not int or not 0 <= sender < N or type(r) is not int or
                r < 0 or type(kind) is not str or kind not in KINDS or type(m['payload']) is not dict):
            return self.reject('types/ranges/kind')
        try: size = len(canonical(m))
        except (ValueError, TypeError, RecursionError): return self.reject('encoding')
        if size > MAX_WIRE: return self.reject('size')
        if kind == 'FETCH':
            if m['payload']: return self.reject('FETCH payload')
            if r in self.finals: self.emit(r, 'FC', self.finals[r], [sender])
            return None
        if r < current: return None
        if r > current:
            if r > current + FUTURE_ROUNDS_AHEAD or self.buffer_bytes + size > FUTURE_BYTES_LIMIT:
                # Never silently drop a potentially required future message.
                self.event('capacity_exceeded', kind='future_buffer', round=r, current=current)
                raise RuntimeError('future-message capacity exceeded; run invalidated')
            self.future[r].append((m, size)); self.buffer_bytes += size
            return None
        return m

    def next(self, r):
        if self.future.get(r):
            m, size = self.future[r].popleft(); self.buffer_bytes -= size
            if not self.future[r]: del self.future[r]
            return m
        try: return self.accept(self.transport.incoming.get(timeout=.01), r)
        except queue.Empty: return None
