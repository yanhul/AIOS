"""Linux local-only bounded JSON transport for B5 qualification.

Peer UID is checked with SO_PEERCRED; application signatures are still
required by the authority endpoint. No TCP listener, no arbitrary commands.
"""
import json
import array
import math
import os
from pathlib import Path
import socket
import socketserver
import stat
import struct
import threading

MAX_FRAME=131072


class IPCError(ValueError): pass


def _object(pairs):
    out={}
    for key,value in pairs:
        if key in out:raise IPCError("duplicate JSON key")
        out[key]=value
    return out


def _nonfinite(_):raise IPCError("nonfinite JSON")


def _read(sock,n):
    data=bytearray()
    while len(data)<n:
        part=sock.recv(n-len(data))
        if not part:raise IPCError("peer disconnected")
        data.extend(part)
    return bytes(data)


def recv_frame(sock):
    n=struct.unpack("!I",_read(sock,4))[0]
    if not 0<n<=MAX_FRAME:raise IPCError("frame bound")
    def _float(text):
        value=float(text)
        if not math.isfinite(value):raise IPCError("nonfinite JSON")
        return value
    def _check(obj):
        if isinstance(obj,str):
            if any(0xD800<=ord(ch)<=0xDFFF for ch in obj):raise IPCError("unpaired surrogate")
        elif isinstance(obj,dict):
            for key,val in obj.items():
                if isinstance(key,str):_check(key)
                _check(val)
        elif isinstance(obj,(list,tuple)):
            for item in obj:_check(item)
    try:
        value=json.loads(_read(sock,n).decode(),object_pairs_hook=_object,parse_constant=_nonfinite,parse_float=_float)
        _check(value)
        return value
    except (UnicodeError,ValueError,RecursionError) as exc:raise IPCError("invalid JSON frame") from exc


def send_frame(sock,value):
    def _check(obj,seen):
        if isinstance(obj,str):
            if any(0xD800<=ord(ch)<=0xDFFF for ch in obj):raise IPCError("unpaired surrogate")
        elif isinstance(obj,dict):
            ident=id(obj)
            if ident in seen:return
            seen.add(ident)
            for key,val in obj.items():
                if isinstance(key,str):_check(key,seen)
                _check(val,seen)
        elif isinstance(obj,(list,tuple)):
            ident=id(obj)
            if ident in seen:return
            seen.add(ident)
            for item in obj:_check(item,seen)
    _check(value,set())
    raw=json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()
    if not 0<len(raw)<=MAX_FRAME:raise IPCError("frame bound")
    sock.sendall(struct.pack("!I",len(raw))+raw)


def send_fence_fds(sock,fds):
    if not 1<=len(fds)<=2:raise IPCError("invalid fence descriptor count")
    payload=array.array("i",fds).tobytes()
    if sock.sendmsg([b"F"],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,payload)])!=1:
        raise IPCError("fence descriptor transfer failed")


def recv_fence_fds(sock,count):
    if count not in (1,2):raise IPCError("invalid fence descriptor count")
    fds=[]
    try:
        size=array.array("i").itemsize
        data,ancillary,flags,_=sock.recvmsg(1,socket.CMSG_SPACE(2*size),socket.MSG_CMSG_CLOEXEC)
        malformed=False
        for level,kind,raw in ancillary:
            if level!=socket.SOL_SOCKET or kind!=socket.SCM_RIGHTS:
                malformed=True;continue
            if len(raw)%size:malformed=True
            values=array.array("i");values.frombytes(raw[:len(raw)-len(raw)%size]);fds.extend(values)
        if malformed or data!=b"F" or flags&(socket.MSG_CTRUNC|socket.MSG_TRUNC) or len(fds)!=count:
            raise IPCError("incomplete fence descriptor transfer")
        for fd in fds:
            if os.get_inheritable(fd):raise IPCError("inheritable fence descriptor")
        return tuple(fds)
    except BaseException:
        for fd in fds:os.close(fd)
        raise


def peer_uid(sock):
    if not hasattr(socket,"SO_PEERCRED"):raise IPCError("Linux peer credentials required")
    _,uid,_=struct.unpack("3i",sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize("3i")))
    return uid


def connect(path,expected_uid,timeout=20):
    if type(expected_uid) is not int or not isinstance(path,(str,Path)):
        raise IPCError("invalid peer binding")
    sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect(str(path))
        if peer_uid(sock)!=expected_uid:
            raise IPCError("unexpected server UID")
        return sock
    except BaseException:
        sock.close();raise


class LocalServer(socketserver.ThreadingMixIn,socketserver.UnixStreamServer):
    """Bounded worker pool, private local path, never unlink another service."""
    daemon_threads=True
    block_on_close=False
    def __init__(self,path,handler,*,max_clients=16):
        path=Path(path)
        parent=path.parent
        info=parent.lstat()
        if (not path.is_absolute() or parent.resolve()!=parent or not stat.S_ISDIR(info.st_mode)
            or info.st_uid!=os.getuid() or info.st_mode&0o022 or os.path.lexists(path)):
            raise IPCError("unsafe socket directory or existing endpoint")
        self._slots=threading.BoundedSemaphore(max_clients)
        self.socket_path=path
        old=os.umask(0o117)  # address socket mode 0660 during bind
        try:super().__init__(str(path),handler,bind_and_activate=True)
        finally:os.umask(old)
        os.chmod(path,0o660)

    def process_request(self,request,address):
        if not self._slots.acquire(blocking=False):
            request.close();return
        try:super().process_request(request,address)
        except BaseException:
            self._slots.release();raise

    def process_request_thread(self,request,address):
        try:super().process_request_thread(request,address)
        finally:self._slots.release()
