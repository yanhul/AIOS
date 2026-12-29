"""Direct regressions for the accepted public writer's actual IPC module."""
import io
import json
import struct
import pytest
from core.vnext_ipc import IPCError,recv_frame,send_frame

class Stream:
    def __init__(self,raw=b''):self.data=io.BytesIO(raw);self.out=b''
    def recv(self,n):return self.data.read(n)
    def sendall(self,raw):self.out+=raw

def frame(raw):return struct.pack('!I',len(raw))+raw

@pytest.mark.parametrize('raw',[b'"\\udbff"',b'{"\\ud800":0}',b'[{"x":["\\udfff"]}]',b'"\\ud83dA"',b'"\\ude00\\ud83d"'])
def test_actual_recv_rejects_unpaired_surrogates(raw):
    with pytest.raises(IPCError):recv_frame(Stream(frame(raw)))

@pytest.mark.parametrize('value',['\ud800',{'\udfff':1},[{'x':['\udbff']}],('hello','\ude00'),{'a':'A\ud83d'}])
def test_actual_send_rejects_without_partial_frame(value):
    s=Stream()
    with pytest.raises(IPCError):send_frame(s,value)
    assert s.out==b''

@pytest.mark.parametrize('value',['😀',{'é':['中文','\\ud800',0.5]},'\u0000',{'a':None,'b':True},['\U0010ffff','\uD7FF','\uE000']])
def test_send_wire_compatible_and_recv_valid_unicode(value):
    s=Stream();send_frame(s,value)
    expected=json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
    assert s.out==frame(expected) and recv_frame(Stream(s.out))==value

def test_shared_objects_keep_wire_format_and_cycles_still_fail():
    shared={'key':'😀'};value=[shared,shared];s=Stream();send_frame(s,value)
    assert recv_frame(Stream(s.out))==value
    cycle=[];cycle.append(cycle);s=Stream()
    with pytest.raises(ValueError):send_frame(s,cycle)
    assert not s.out
