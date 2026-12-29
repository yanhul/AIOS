"""L5 same-host transferable exclusion for trusted service transactions.

Linux flock is attached to the open file description. A duplicated SCM_RIGHTS
descriptor keeps the lock alive after the originating process/socket dies.
Never explicitly unlock a transferred description; close only your copy.
"""
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import stat
import time


@contextmanager
def transaction_lock(filename,timeout=15):
    path=Path(str(filename)+".fence")
    fd=os.open(path,os.O_RDWR|os.O_CREAT|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1:
            raise OSError("unsafe transaction fence file")
        deadline=time.monotonic()+timeout
        while True:
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);break
            except BlockingIOError:
                if time.monotonic()>=deadline:raise TimeoutError("transaction fence busy")
                time.sleep(.01)
        current=path.lstat()
        if (current.st_dev,current.st_ino)!=(st.st_dev,st.st_ino):raise OSError("transaction fence replaced")
        yield fd
    finally:
        # LOCK_UN here would unlock the receiver's duplicate too.
        os.close(fd)
