"""Regression for actual public IPC numeric overflow in the real module."""
import io
import struct
import pytest
from core.vnext_ipc import IPCError,recv_frame

class Stream:
    def __init__(self,raw):self.data=io.BytesIO(struct.pack('!I',len(raw))+raw)
    def recv(self,n):return self.data.read(n)

@pytest.mark.parametrize('raw',[b'1e309',b'-1e9999',b'[{"x": -42e500}]',b'{"a":[1,2e400]}',b'1.7976931348623159e308',b'NaN',b'-Infinity'])
def test_nonfinite_rejected(raw):
    with pytest.raises(IPCError):recv_frame(Stream(raw))

@pytest.mark.parametrize('raw,expected',[(b'1e308',1e308),(b'-1e308',-1e308),(b'1.7976931348623157e308',1.7976931348623157e308),
    (b'{"s":"1e999","a":[0.25,1,2.5]}',{'s':'1e999','a':[0.25,1,2.5]}),(b'1e-999',0.0)])
def test_finite_roundtrip(raw,expected):
    assert recv_frame(Stream(raw))==expected
