import json,os,queue,select,socket,struct,threading,time
from pathlib import Path
from collections import OrderedDict
import configuration
from consensus_v3 import canonical,MAX_WIRE

QUEUE_LIMIT = 4096


def atomic_json(path, value):
    path = Path(path)
    temp = path.with_suffix('.tmp')
    temp.write_text(json.dumps(value, indent=2)+'\n')
    for attempt in range(6):
        try:
            temp.replace(path)
            return
        except PermissionError:
            if attempt == 5: raise
            time.sleep(.02 * 2**attempt)


def exact(conn, size):
    result = bytearray()
    while len(result) < size:
        part = conn.recv(size-len(result))
        if not part: raise ConnectionError('stream closed in frame')
        result.extend(part)
    return bytes(result)


def send_frame(conn, obj, limit=MAX_WIRE):
    body = canonical(obj)
    if not 0 < len(body) <= limit: raise ValueError('outgoing frame size')
    conn.sendall(struct.pack('>I', len(body))+body)


def recv_frame(conn, limit=MAX_WIRE):
    size = struct.unpack('>I', exact(conn, 4))[0]
    if not 0 < size <= limit: raise ValueError('incoming frame size')
    return json.loads(exact(conn, size))


class Transport:
    def __init__(self, index, hosts, cfg, event):
        self.index, self.hosts, self.cfg, self.event = index, hosts, cfg, event
        self.incoming = queue.Queue(maxsize=QUEUE_LIMIT)
        self.errors = queue.Queue()
        self.outgoing = [queue.Queue(maxsize=QUEUE_LIMIT) for _ in hosts]
        self.stop = threading.Event()
        self.session = cfg['session']
        self.seen = OrderedDict()
        self.seen_lock = threading.Lock()
        self.connections = []
        self.connection_lock = threading.Lock()
        # create_server enables SO_REUSEADDR on POSIX for closed TIME_WAIT
        # connections, without enabling simultaneous SO_REUSEPORT listeners.
        self.listener = socket.create_server(
            (cfg.get('bind_host', '0.0.0.0'), hosts[index]['port']), backlog=32)
        self.listener.settimeout(.5)
        self.counter = 0
        threading.Thread(target=self.accept, daemon=True).start()
        for dest in range(len(hosts)):
            if dest != index: threading.Thread(target=self.writer, args=(dest,), daemon=True).start()

    def accept(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.listener.accept()
                with self.connection_lock:
                    if len(self.connections) >= 64:
                        conn.close(); continue
                    self.connections.append(conn)
                threading.Thread(target=self.reader, args=(conn,), daemon=True).start()
            except socket.timeout: pass
            except OSError: break

    def reader(self, conn):
        conn.settimeout(self.cfg.get('frame_timeout_seconds', 30))
        try:
            while not self.stop.is_set():
                if not select.select([conn], [], [], .5)[0]: continue
                packet = recv_frame(conn)
                if (type(packet) is not dict or set(packet) != {'id', 'message', 'session', 'sender'}
                        or packet['session'] != self.session
                        or type(packet['sender']) is not int or not 0 <= packet['sender'] < len(self.hosts)
                        or type(packet['id']) is not str or not 0 < len(packet['id']) <= 100):
                    raise ValueError('transport envelope')
                # ACK only after enqueue. Retransmission after a lost ACK is safe.
                key = (packet['sender'], packet['id'])
                with self.seen_lock:
                    payload_hash = configuration.sha(packet['message'])
                    if key in self.seen:
                        if self.seen[key] != payload_hash: raise ValueError('message-id payload substitution')
                    else:
                        self.incoming.put(packet['message'], timeout=5)
                        self.seen[key] = payload_hash
                        while len(self.seen) > 8192: self.seen.popitem(last=False)
                send_frame(conn, {'ack': packet['id']}, 1024)
        except queue.Full as exc:
            # A full inbound queue closes the link; record it as a capacity event.
            if not self.stop.is_set(): self.event('capacity_exceeded', kind='incoming_queue', error=repr(exc))
        except (OSError, ConnectionError, ValueError, KeyError, TypeError) as exc:
            if not self.stop.is_set(): self.event('peer_connection_closed', error=repr(exc))
        finally:
            conn.close()
            with self.connection_lock:
                if conn in self.connections: self.connections.remove(conn)

    def writer(self, dest):
        conn = None
        try:
            while not self.stop.is_set():
                try: packet = self.outgoing[dest].get(timeout=.2)
                except queue.Empty: continue
                deadline = time.monotonic()+self.cfg.get('send_deadline_seconds', 90)
                attempts = 0
                while not self.stop.is_set():
                    attempts += 1
                    try:
                        if conn is None:
                            host = self.hosts[dest]
                            conn = socket.create_connection((host['host'], host['port']), timeout=10)
                            conn.settimeout(self.cfg.get('frame_timeout_seconds', 30))
                        send_frame(conn, packet)
                        if recv_frame(conn, 1024) != {'ack': packet['id']}:
                            raise ValueError('acknowledgement mismatch')
                        break
                    except (OSError, ConnectionError, ValueError) as exc:
                        if conn: conn.close()
                        conn = None
                        self.event('send_retry', destination=dest, message_id=packet['id'],
                                   attempt=attempts, error=repr(exc))
                        if time.monotonic() >= deadline:
                            raise TimeoutError('peer delivery deadline exceeded')
                        time.sleep(.2)
        except Exception as exc:
            if not self.stop.is_set(): self.errors.put(repr(exc))
        finally:
            if conn: conn.close()

    def send(self, dest, message):
        if type(dest) is not int or not 0 <= dest < len(self.hosts): raise ValueError('destination')
        if dest == self.index:
            self.incoming.put(message, timeout=5)
        else:
            self.counter += 1
            self.outgoing[dest].put({'id': f'{self.index}:{self.counter}', 'sender': self.index,
                                   'session': self.session, 'message': message}, timeout=5)

    def close(self):
        self.stop.set()
        self.listener.close()
        with self.connection_lock:
            for conn in self.connections:
                try: conn.shutdown(socket.SHUT_RDWR)
                except OSError: pass

