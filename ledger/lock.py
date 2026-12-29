"""One writer at a time. Two writers that both read "last record: 9" would both write record 10."""
import os
from contextlib import contextmanager

if os.name == "nt":
    import msvcrt
else:
    import fcntl

FAR = 2 ** 40  # Windows locks a byte range, so lock one byte far past the end and leave the records readable


@contextmanager
def only_writer(path):
    """Wait for a turn at the log. The system gives the turn back if the program holding it dies."""
    with open(path, "a") as log:
        if os.name == "nt":
            os.lseek(log.fileno(), FAR, os.SEEK_SET)
            msvcrt.locking(log.fileno(), msvcrt.LK_LOCK, 1)  # tries for ten seconds, then raises OSError
            try:
                yield
            finally:
                os.lseek(log.fileno(), FAR, os.SEEK_SET)
                msvcrt.locking(log.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            fcntl.flock(log, fcntl.LOCK_EX)
            yield
