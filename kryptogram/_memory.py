"""KryptoGram - aiuti interni per ridurre le copie dei segreti in memoria (KI-5, ``SECURITY.md``).

Azzeramento **best effort**: si azzerano solo i buffer modificabili (``bytearray``) posseduti da KryptoGram. ``bytes``
e ``str`` sono immutabili e PyNaCl/argon2-cffi li richiedono per chiavi e messaggi: quelle copie si possono solo
rilasciare presto, non azzerare. Dove la libreria vuole ``bytes`` non si tiene una copia ``bytearray`` "da azzerare":
sarebbe una copia in piu' e l'originale resterebbe comunque.
"""

from __future__ import annotations

import contextlib
import io
import os

__all__ = ["MemoryReader", "join_secret", "wipe", "wipe_bytesio"]


def wipe(buf: bytearray) -> None:
    """Azzera ``buf`` sul posto senza cambiarne la lunghezza (funziona anche con ``memoryview`` ancora aperte).

    ``TypeError`` per ``bytes``/``str``: non si puo' azzerarli e non si deve far finta di averlo fatto.
    """
    if not isinstance(buf, bytearray):
        raise TypeError("wipe accetta solo bytearray (bytes/str sono immutabili)")
    buf[:] = bytes(len(buf))


def wipe_bytesio(buf: io.BytesIO) -> None:
    """Azzera in place il contenuto di un ``BytesIO`` che ha ospitato un segreto (best effort)."""
    with contextlib.suppress(ValueError, BufferError), buf.getbuffer() as view:
        view[:] = bytes(len(view))


def join_secret(*parts: bytes | bytearray) -> bytearray:
    """Concatena segreti in un ``bytearray`` allocato una volta sola: chi chiama lo azzera con :func:`wipe`."""
    out = bytearray(sum(len(p) for p in parts))
    pos = 0
    for part in parts:
        out[pos : pos + len(part)] = part
        pos += len(part)
    return out


class MemoryReader:
    """Lettore sequenziale su una ``memoryview``: ``read`` restituisce viste, non copie, del chiaro.

    Le viste valgono finche' il buffer non e' azzerato: il chiamante deve consumarle subito.
    """

    def __init__(self, view: memoryview) -> None:
        self._view: memoryview | None = view
        self._pos = 0

    def read(self, n: int = -1) -> memoryview:
        view = self._view
        if view is None:
            raise ValueError("lettore chiuso")
        end = len(view) if n is None or n < 0 else min(len(view), self._pos + n)
        out = view[self._pos : end]
        self._pos = end
        return out

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        view = self._view
        if view is None:
            raise ValueError("lettore chiuso")
        base = {os.SEEK_SET: 0, os.SEEK_CUR: self._pos, os.SEEK_END: len(view)}[whence]
        self._pos = max(0, min(len(view), base + offset))
        return self._pos

    def tell(self) -> int:
        return self._pos

    def close(self) -> None:
        self._view = None
