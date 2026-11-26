import queue
import socket
import time
import pytest
from transport import Transport, send_frame, recv_frame

@pytest.fixture
def transport():
    sockets = [socket.socket(),socket.socket()]
    for s in sockets: s.bind(('127.0.0.1',0))
    hosts = [{'host':'127.0.0.1','port':s.getsockname()[1]} for s in sockets]
    for s in sockets:s.close()
    events=[]
    cfg={'session':'test-session','send_deadline_seconds':3,'frame_timeout_seconds':1,'bind_host':'127.0.0.1'}
    a=Transport(0,hosts,cfg,lambda *args,**kw:events.append((args,kw)))
    b=Transport(1,hosts,cfg,lambda *args,**kw:events.append((args,kw)))
    yield a,b,hosts,events
    a.close();b.close()

def test_real_tcp_delivery_and_reconnect(transport):
    a,b,_,events=transport
    a.send(1,{'value':1});assert b.incoming.get(timeout=3)=={'value':1}
    # Drop the receiver's established connection. Sender must reconnect/retry.
    time.sleep(.05)
    with b.connection_lock:
        for conn in list(b.connections):
            try:conn.shutdown(socket.SHUT_RDWR)
            except OSError:pass
    a.send(1,{'value':2});assert b.incoming.get(timeout=4)=={'value':2}
    assert a.errors.empty()

def test_duplicate_after_lost_ack_enqueued_once(transport):
    _,b,hosts,_=transport
    packet={'session':'test-session','sender':0,'id':'same','message':{'x':1}}
    for _ in range(2):
        with socket.create_connection(('127.0.0.1',hosts[1]['port']),timeout=2) as sock:
            send_frame(sock,packet);assert recv_frame(sock)=={'ack':'same'}
    assert b.incoming.get(timeout=2)=={'x':1}
    with pytest.raises(queue.Empty):b.incoming.get(timeout=.1)

def test_wrong_session_and_id_substitution_rejected(transport):
    _,b,hosts,_=transport
    def deliver(packet):
        with socket.create_connection(('127.0.0.1',hosts[1]['port']),timeout=2) as sock:
            send_frame(sock,packet);return recv_frame(sock)
    good={'session':'test-session','sender':0,'id':'id','message':{'x':1}}
    with pytest.raises((ConnectionError,OSError)):deliver({**good,'session':'old-run'})
    assert deliver(good)=={'ack':'id'}
    with pytest.raises((ConnectionError,OSError)):deliver({**good,'message':{'x':2}})
    assert b.incoming.get(timeout=2)=={'x':1}
    assert deliver({**good,'id':'new'})=={'ack':'new'}
