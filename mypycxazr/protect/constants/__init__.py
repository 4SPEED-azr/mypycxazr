"""Constant / data handling (spec section 7).

What this does
--------------
String and bytes literals are one of the loudest sources of source-level
information in a compiled extension: ``strings(1)`` on a normal mypyc build
prints every literal the program contains, in order.

At ``strong`` and above the literal *descriptions* that mypyc writes into
``CPyLit_Str`` / ``CPyLit_Bytes`` are encrypted with a ChaCha20 keystream
(per-group key derived from the build seed) and emitted into a mutable blob.
The tables are decoded once, in place, at the top of ``CPyGlobalsInit()``,
immediately before ``CPyStatics_Initialize()``.  Runtime behaviour is
bit-for-bit identical: the decoder runs before any literal is read, and
Python objects are constructed from exactly the same bytes as before.

What this does NOT do
---------------------
* It is **not** a secret-key scheme: the key and the decoding loop are both
  in the binary; anyone with a debugger can recover the plaintext.  The goal
  is to defeat naive ``strings``/``hexdump`` inspection and to raise the cost
  of bulk extraction.
* No private key, API token or other genuine secret may ever be placed in the
  compiler output.  If you need a secret, it does not belong in the binary.
* Names that Python requires at runtime (method names in ``PyModuleDef``,
  ``__qualname__``, traceback filenames, docstrings) are never touched,
  because changing them would change observable Python behaviour.

See docs/security-model.md for the resulting residual exposure.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Any

_MASK32 = 0xFFFFFFFF
_SIGMA = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)


def literal_key(seed: str) -> bytes:
    """Deterministic 32-byte key derived from ``seed``.

    The seed is the compilation group identity, so identical inputs give
    identical output (reproducible builds) while two unrelated projects do
    not share a key.
    """
    return hashlib.sha256(("mypyc-protect-literals\0" + seed).encode("utf-8")).digest()


def literal_nonce(key: bytes) -> bytes:
    """Deterministic 12-byte ChaCha20 nonce derived from the table key."""
    return hashlib.sha256(b"mypyc-protect-chacha20-nonce\0" + key).digest()[:12]


def xor_bytes(data: bytes, key: bytes) -> bytes:
    """Plain repeating-key XOR (kept for callers that need a simple mask)."""
    if not key:
        return data
    klen = len(key)
    return bytes(b ^ key[i % klen] for i, b in enumerate(data))


def _rotl32(v: int, n: int) -> int:
    return ((v << n) & _MASK32) | (v >> (32 - n))


def _quarter_round(x: list[int], a: int, b: int, c: int, d: int) -> None:
    x[a] = (x[a] + x[b]) & _MASK32
    x[d] = _rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & _MASK32
    x[b] = _rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & _MASK32
    x[d] = _rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & _MASK32
    x[b] = _rotl32(x[b] ^ x[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    """One 64-byte ChaCha20 block (RFC 8439, 32-byte key, 12-byte nonce)."""
    if len(key) != 32:
        raise ValueError("ChaCha20 key must be 32 bytes")
    if len(nonce) != 12:
        raise ValueError("ChaCha20 nonce must be 12 bytes")
    state = (
        list(_SIGMA)
        + list(struct.unpack("<8I", key))
        + [counter & _MASK32]
        + list(struct.unpack("<3I", nonce))
    )
    work = state[:]
    for _ in range(10):
        _quarter_round(work, 0, 4, 8, 12)
        _quarter_round(work, 1, 5, 9, 13)
        _quarter_round(work, 2, 6, 10, 14)
        _quarter_round(work, 3, 7, 11, 15)
        _quarter_round(work, 0, 5, 10, 15)
        _quarter_round(work, 1, 6, 11, 12)
        _quarter_round(work, 2, 7, 8, 13)
        _quarter_round(work, 3, 4, 9, 14)
    out = [(work[i] + state[i]) & _MASK32 for i in range(16)]
    return struct.pack("<16I", *out)


def chacha20_xor(
    data: bytes, key: bytes, nonce: bytes | None = None, counter: int = 0
) -> bytes:
    """XOR ``data`` with the ChaCha20 keystream starting at ``counter``."""
    if nonce is None:
        nonce = literal_nonce(key)
    if not data:
        return b""
    out = bytearray(len(data))
    for off in range(0, len(data), 64):
        block = chacha20_block(key, counter + off // 64, nonce)
        chunk = data[off : off + 64]
        out[off : off + len(chunk)] = bytes(a ^ b for a, b in zip(chunk, block))
    return bytes(out)


@dataclass
class EncodedBlob:
    """A mangled literal table, ready to be emitted as C."""

    #: Contents of the mutable blob (already obfuscated).
    blob: bytes
    #: Byte offset of each original table entry inside ``blob``.
    offsets: list[int] = field(default_factory=list)
    #: The key used, emitted verbatim so the decoder can reverse it.
    key: bytes = b""
    #: The ChaCha20 nonce used for this blob.
    nonce: bytes = b""

    def pointer_initializer(self, blob_name: str) -> str:
        if not self.offsets:
            return "{ 0 }"
        return "{\n" + "".join(
            f"    &{blob_name}[{off}],\n" for off in self.offsets
        ) + "}"

    @property
    def size(self) -> int:
        return len(self.blob)


DECODER_NAME = "CPyProtect_DecodeLiterals"


def blob_name(kind: str) -> str:
    """Name of the mutable blob for a literal table (``kind``: ``Str``/``Bytes``)."""
    return f"CPyProtect_Lit{kind}Blob"


def encode_table(components: list[bytes], key: bytes) -> EncodedBlob:
    """Pack ``components`` into one ChaCha20-obfuscated blob.

    Each component becomes a NUL-terminated record, matching what
    ``c_string_array_initializer`` would have produced unobfuscated, so the
    runtime parser in ``CPyStatics_Initialize`` sees exactly the same bytes
    after decoding.
    """
    offsets: list[int] = []
    plain = bytearray()
    for comp in components:
        offsets.append(len(plain))
        plain.extend(comp)
        plain.append(0)
    nonce = literal_nonce(key)
    return EncodedBlob(
        blob=chacha20_xor(bytes(plain), key, nonce), offsets=offsets, key=key, nonce=nonce
    )


#: Static C helper implementing RFC 8439 ChaCha20 (32-byte key, 12-byte nonce,
#: little-endian words) and in-place XOR of a buffer with its keystream.
_CHACHA20_C = r"""
#define CPYPROTECT_QR(a, b, c, d) do { \
        x[a] += x[b]; x[d] = CPyProtect_Rotl32(x[d] ^ x[a], 16); \
        x[c] += x[d]; x[b] = CPyProtect_Rotl32(x[b] ^ x[c], 12); \
        x[a] += x[b]; x[d] = CPyProtect_Rotl32(x[d] ^ x[a], 8); \
        x[c] += x[d]; x[b] = CPyProtect_Rotl32(x[b] ^ x[c], 7); \
    } while (0)

static uint32_t CPyProtect_Rotl32(uint32_t v, int n)
{
    return (v << n) | (v >> (32 - n));
}

static void CPyProtect_ChaChaBlock(const unsigned char *key, uint32_t counter,
                                   const unsigned char *nonce, unsigned char *out)
{
    uint32_t st[16], x[16];
    int i, r;
    st[0] = 0x61707865u;
    st[1] = 0x3320646eu;
    st[2] = 0x79622d32u;
    st[3] = 0x6b206574u;
    for (i = 0; i < 8; i++) {
        st[4 + i] = ((uint32_t)key[4 * i]) | ((uint32_t)key[4 * i + 1] << 8)
            | ((uint32_t)key[4 * i + 2] << 16) | ((uint32_t)key[4 * i + 3] << 24);
    }
    st[12] = counter;
    for (i = 0; i < 3; i++) {
        st[13 + i] = ((uint32_t)nonce[4 * i]) | ((uint32_t)nonce[4 * i + 1] << 8)
            | ((uint32_t)nonce[4 * i + 2] << 16) | ((uint32_t)nonce[4 * i + 3] << 24);
    }
    for (i = 0; i < 16; i++) {
        x[i] = st[i];
    }
    for (r = 0; r < 10; r++) {
        CPYPROTECT_QR(0, 4, 8, 12);
        CPYPROTECT_QR(1, 5, 9, 13);
        CPYPROTECT_QR(2, 6, 10, 14);
        CPYPROTECT_QR(3, 7, 11, 15);
        CPYPROTECT_QR(0, 5, 10, 15);
        CPYPROTECT_QR(1, 6, 11, 12);
        CPYPROTECT_QR(2, 7, 8, 13);
        CPYPROTECT_QR(3, 4, 9, 14);
    }
    for (i = 0; i < 16; i++) {
        uint32_t v = x[i] + st[i];
        out[4 * i] = (unsigned char)(v & 0xffu);
        out[4 * i + 1] = (unsigned char)((v >> 8) & 0xffu);
        out[4 * i + 2] = (unsigned char)((v >> 16) & 0xffu);
        out[4 * i + 3] = (unsigned char)((v >> 24) & 0xffu);
    }
}

#undef CPYPROTECT_QR

static void CPyProtect_ChaCha20Xor(unsigned char *data, size_t len,
                                   const unsigned char *key,
                                   const unsigned char *nonce)
{
    unsigned char block[64];
    size_t off = 0;
    uint32_t counter = 0;
    while (off < len) {
        size_t i, n = len - off;
        if (n > 64) {
            n = 64;
        }
        CPyProtect_ChaChaBlock(key, counter, nonce, block);
        for (i = 0; i < n; i++) {
            data[off + i] ^= block[i];
        }
        off += n;
        counter++;
    }
}
"""


def _c_bytes(values: bytes) -> str:
    return ", ".join(str(b) for b in values)


def emit_decoder(blobs: list[tuple[str, EncodedBlob]]) -> str:
    """C source for the in-place ChaCha20 decoder (static functions)."""
    if not blobs:
        return ""
    lines = ["#include <stdint.h>", _CHACHA20_C.strip(), ""]
    lines.append("static void " + DECODER_NAME + "(void)")
    lines.append("{")
    seen: dict[bytes, int] = {}
    for idx, (name, blob) in enumerate(blobs):
        key = blob.key
        if len(key) != 32:
            raise ValueError("literal key must be 32 bytes")
        nonce = blob.nonce or literal_nonce(key)
        kidx = seen.get(key)
        if kidx is None:
            kidx = len(seen)
            seen[key] = kidx
            lines.append(
                f"    static const unsigned char key{kidx}[32] = {{ {_c_bytes(key)} }};"
            )
        nidx = idx
        lines.append(
            f"    static const unsigned char nonce{nidx}[12] = {{ {_c_bytes(nonce)} }};"
        )
        lines.append(
            f"    CPyProtect_ChaCha20Xor((unsigned char *){name}, {blob.size}u, "
            f"key{kidx}, nonce{nidx});"
        )
    lines.append("}")
    return "\n".join(lines) + "\n"
