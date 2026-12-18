"""Integrity self-check (``maximum`` and above): detection, not prevention.

Threat model
------------
The other features make the module *harder to read*.  This one makes it
*louder* if somebody edits it after the build: an attacker who patches
``PyInit_`` to disable a check, swaps a literal, or rewrites a branch gets a
module that refuses to import instead of one that quietly does the wrong
thing.

It is explicitly **not** tamper-proof.  Anyone who can rewrite the binary can
also rewrite this check; the goal is to raise the bar from "edit a byte with
a hex editor" to "re-implement the scheme", and to make accidental corruption
and naive patching obvious.

How it works
------------
1. Codegen emits a fixed 40-byte block into the module: an 8-byte magic
   followed by a 32-byte, all-zero SHA-256 digest slot.
2. After linking, :func:`stamp` reads the finished file, computes
   SHA-256 over every byte while treating the digest slot as zero, and
   writes the 32-byte result into the slot.  Stamping is the last build step
   so that nothing (``strip`` included) invalidates it.
3. At import time the generated ``CPyProtect_VerifyIntegrity`` re-reads the
   module file through ``dladdr()``/``__file__``, recomputes the same hash
   and compares it in constant time.  A mismatch raises ``RuntimeError`` and
   the import fails.

If the module file is unavailable the check is skipped rather than failing an
otherwise healthy import -- see ``docs/security-model.md``.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import Any

#: First 8 bytes of the emitted block.  Chosen to be distinctive so that
#: scanning the file for it cannot be confused with ordinary data.
MAGIC = b"MyPyCPr1"

#: SHA-256 output size in bytes.
DIGEST_SIZE = 32

#: magic + 32-byte digest, laid out exactly as codegen emits it.
BLOCK_SIZE = len(MAGIC) + DIGEST_SIZE

assert len(MAGIC) == 8, "the emitted block hardcodes an 8-byte magic"

#: FNV-1a 64-bit parameters (kept as a public helper; no longer used for the
#: integrity digest, which is SHA-256).
FNV_OFFSET = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3

#: C name of the emitted block.
BLOCK_NAME = "CPyProtect_IntegrityBlock"

#: C name of the generated verifier.
VERIFY_NAME = "CPyProtect_VerifyIntegrity"


class IntegrityError(Exception):
    """Raised when a module file cannot be stamped or verified."""


def fnv1a64(data: bytes, h: int = FNV_OFFSET) -> int:
    """FNV-1a over ``data``, starting from ``h``."""
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & 0xFFFFFFFFFFFFFFFF
    return h


def find_block(data: bytes) -> int:
    """Offset of the single integrity block, or raise :class:`IntegrityError`.

    A second match means the file was patched carelessly (or a future toolchain
    happened to reproduce the magic); either way the file is ambiguous and we
    refuse to touch it.
    """
    hits: list[int] = []
    start = 0
    while True:
        i = data.find(MAGIC, start)
        if i < 0:
            break
        hits.append(i)
        start = i + 1
        if len(hits) > 1:
            break
    if not hits:
        raise IntegrityError("integrity block not found: was the module built with protect=maximum?")
    if len(hits) > 1:
        raise IntegrityError(f"integrity block found {len(hits)} times; refusing to guess")
    if hits[0] + BLOCK_SIZE > len(data):
        raise IntegrityError("integrity block is truncated")
    return hits[0]


def file_digest(data: bytes, block_offset: int) -> bytes:
    """SHA-256 of ``data`` with the 32-byte digest slot treated as zero."""
    head = data[: block_offset + len(MAGIC)]
    tail = data[block_offset + BLOCK_SIZE :]
    return hashlib.sha256(head + b"\0" * DIGEST_SIZE + tail).digest()


def read_digest(data: bytes, block_offset: int) -> bytes:
    start = block_offset + len(MAGIC)
    raw = data[start : start + DIGEST_SIZE]
    if len(raw) != DIGEST_SIZE:
        raise IntegrityError("integrity block is truncated")
    return raw


def stamp(path: str) -> bytes:
    """Write the SHA-256 digest of ``path`` into its integrity block.

    Returns the digest that was written.  Idempotent: stamping twice with an
    unchanged file yields the same value.
    """
    with open(path, "rb") as f:
        data = bytearray(f.read())
    offset = find_block(bytes(data))
    digest = file_digest(bytes(data), offset)
    data[offset + len(MAGIC) : offset + BLOCK_SIZE] = digest
    with open(path, "wb") as f:
        f.write(data)
    return digest


def verify(path: str) -> bool:
    """True when ``path`` matches the digest stamped into it."""
    with open(path, "rb") as f:
        data = f.read()
    offset = find_block(data)
    return hmac.compare_digest(file_digest(data, offset), read_digest(data, offset))


def build_identity(*, level: str, seed: str, modules: list[str], extra: str = "") -> bytes:
    """Stable 32-byte identity of a protected build.

    Used by the reproducibility tests: two builds of the same inputs with the
    same seed must produce the same identity, and changing any input must
    change it.
    """
    h = hashlib.sha256()
    h.update(b"mypyc-protect\0")
    h.update(level.encode() + b"\0")
    h.update(seed.encode("utf-8", "surrogateescape") + b"\0")
    for m in modules:
        h.update(m.encode("utf-8", "surrogateescape") + b"\0")
    h.update(extra.encode("utf-8", "surrogateescape"))
    return h.digest()


#: SHA-256 round constants.
_SHA256_K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1,
    0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786,
    0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147,
    0x06CA6351, 0x14292967, 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85, 0xA2BFE8A1, 0xA81A664B,
    0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A,
    0x5B9CCA4F, 0x682E6FF3, 0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)


def integrity_c_code() -> str:
    """C source for the runtime verifier, emitted into ``__native.c``.

    Kept here (rather than as a string literal in codegen) so that the C side
    and the Python side of the same scheme live in one file and can be
    reviewed together.

    Locating the module file is the fiddly part: ``module.__file__`` is not
    populated yet when a single-phase extension's exec function runs, so the
    primary route is ``dladdr()`` on the block itself, which answers "which
    object file is this address in?" for any linked-in symbol.  ``__file__``
    remains as a fallback for toolchains without dladdr.
    """
    lit = MAGIC.decode("ascii")
    zeros = "\\0" * DIGEST_SIZE
    k_init = ", ".join(f"0x{k:08x}u" for k in _SHA256_K)
    return f"""#if defined(__unix__) || defined(__APPLE__)
#include <dlfcn.h>
#define MYPYC_PROTECT_DLADDR 1
#endif

/* volatile so the compiler cannot fold the check below into a constant and
   then delete the block as unused; const would let it do exactly that.
   The initializer is a *string literal* so the magic exists exactly once in
   the linked file: a second copy (for example a C string passed to memcmp)
   would make the scanner see two blocks and refuse to stamp. */
static volatile unsigned char {BLOCK_NAME}[{BLOCK_SIZE}] = "{lit}{zeros}";

/* Byte-wise compare against the block itself, never against a C string
   literal: reading the volatile array keeps this a real memory read, so no
   extra copy of the magic can appear in .rodata. */
static int CPyProtect_MatchMagic(const unsigned char *p)
{{
    int k;
    for (k = 0; k < {len(MAGIC)}; k++)
        if (p[k] != {BLOCK_NAME}[k])
            return 0;
    return 1;
}}

#define CPYPROTECT_ROR32(v, n) (((v) >> (n)) | ((v) << (32 - (n))))

static const uint32_t CPyProtect_Sha256K[64] = {{ {k_init} }};

static void CPyProtect_Sha256Block(uint32_t *h, const unsigned char *p, size_t nblocks)
{{
    size_t b;
    for (b = 0; b < nblocks; b++, p += 64) {{
        uint32_t w[64], a, bb, c, d, e, f, g, hh;
        int i;
        for (i = 0; i < 16; i++) {{
            w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16)
                | ((uint32_t)p[4 * i + 2] << 8) | (uint32_t)p[4 * i + 3];
        }}
        for (i = 16; i < 64; i++) {{
            uint32_t s0 = CPYPROTECT_ROR32(w[i - 15], 7) ^ CPYPROTECT_ROR32(w[i - 15], 18)
                ^ (w[i - 15] >> 3);
            uint32_t s1 = CPYPROTECT_ROR32(w[i - 2], 17) ^ CPYPROTECT_ROR32(w[i - 2], 19)
                ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }}
        a = h[0]; bb = h[1]; c = h[2]; d = h[3];
        e = h[4]; f = h[5]; g = h[6]; hh = h[7];
        for (i = 0; i < 64; i++) {{
            uint32_t S1 = CPYPROTECT_ROR32(e, 6) ^ CPYPROTECT_ROR32(e, 11) ^ CPYPROTECT_ROR32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + CPyProtect_Sha256K[i] + w[i];
            uint32_t S0 = CPYPROTECT_ROR32(a, 2) ^ CPYPROTECT_ROR32(a, 13) ^ CPYPROTECT_ROR32(a, 22);
            uint32_t maj = (a & bb) ^ (a & c) ^ (bb & c);
            uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = bb; bb = a; a = t1 + t2;
        }}
        h[0] += a; h[1] += bb; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }}
}}

static void CPyProtect_Sha256(const unsigned char *data, size_t len, unsigned char *out)
{{
    uint32_t h[8] = {{
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    }};
    unsigned char tail[128];
    size_t blocks = len / 64;
    size_t rem = len % 64;
    uint64_t bits = (uint64_t)len * 8;
    size_t i, tlen;
    CPyProtect_Sha256Block(h, data, blocks);
    for (i = 0; i < rem; i++)
        tail[i] = data[blocks * 64 + i];
    tail[rem++] = 0x80u;
    tlen = (rem <= 56) ? 64 : 128;
    for (i = rem; i < tlen; i++)
        tail[i] = 0;
    for (i = 0; i < 8; i++)
        tail[tlen - 8 + i] = (unsigned char)(bits >> (56 - 8 * i));
    CPyProtect_Sha256Block(h, tail, tlen / 64);
    for (i = 0; i < 8; i++) {{
        out[4 * i] = (unsigned char)(h[i] >> 24);
        out[4 * i + 1] = (unsigned char)(h[i] >> 16);
        out[4 * i + 2] = (unsigned char)(h[i] >> 8);
        out[4 * i + 3] = (unsigned char)h[i];
    }}
}}

#undef CPYPROTECT_ROR32

/* Locate this object file on disk.  Returns 0 and sets *out to the path, or
   returns 0 without a path when the module cannot be located at all. */
static int CPyProtect_ModulePath(PyObject *module, const char **out)
{{
    PyObject *fileobj;
    static char buf[4096];
    const char *p;

    *out = NULL;
#ifdef MYPYC_PROTECT_DLADDR
    {{
        Dl_info info;
        if (dladdr((void *)(size_t)&{BLOCK_NAME}[0], &info) && info.dli_fname
            && info.dli_fname[0] == '/') {{
            *out = info.dli_fname;
            return 1;
        }}
    }}
#endif
    fileobj = PyObject_GetAttrString(module, "__file__");
    if (fileobj == NULL) {{
        PyErr_Clear();
        return 0;
    }}
    if (PyUnicode_Check(fileobj)) {{
        p = PyUnicode_AsUTF8(fileobj);
        if (p != NULL && strlen(p) < sizeof(buf)) {{
            strcpy(buf, p);
            *out = buf;
            Py_DECREF(fileobj);
            return 1;
        }}
    }}
    Py_DECREF(fileobj);
    PyErr_Clear();
    return 0;
}}

/* Recompute the SHA-256 digest of the module file and compare it with the
   value stamped in after linking.  Returns 0 when the file is intact or when
   it cannot be located (see docs/security-model.md); -1 with an exception set
   when the file has been modified. */
static int {VERIFY_NAME}(PyObject *module)
{{
    const char *path = NULL;
    FILE *f;
    long size;
    unsigned char *buf;
    unsigned char stored[{DIGEST_SIZE}], calc[{DIGEST_SIZE}];
    unsigned char diff = 0;
    size_t i, hit = 0, hits = 0;

    /* Keep the block alive even if nothing else references it. */
    if ({BLOCK_NAME}[0] != '{lit[0]}') {{
        PyErr_SetString(PyExc_RuntimeError, "MyPyC-Protect: integrity block corrupted");
        return -1;
    }}

    if (!CPyProtect_ModulePath(module, &path) || path == NULL)
        return 0;  /* nothing to verify against: do not break the import */

    f = fopen(path, "rb");
    if (f == NULL)
        return 0;
    if (fseek(f, 0, SEEK_END) != 0 || (size = ftell(f)) < 0 || size < {BLOCK_SIZE}) {{
        fclose(f);
        return 0;
    }}
    rewind(f);
    buf = (unsigned char *)PyMem_Malloc((size_t)size);
    if (buf == NULL || fread(buf, 1, (size_t)size, f) != (size_t)size) {{
        PyMem_Free(buf);
        fclose(f);
        return 0;
    }}
    fclose(f);

    for (i = 0; i + {BLOCK_SIZE} <= (size_t)size; i++) {{
        if (CPyProtect_MatchMagic(buf + i)) {{
            hits++;
            hit = i;
            if (hits > 1) break;
        }}
    }}
    if (hits != 1) {{
        PyErr_SetString(PyExc_RuntimeError, "MyPyC-Protect: integrity block not found or duplicated");
        PyMem_Free(buf);
        return -1;
    }}

    for (i = 0; i < {DIGEST_SIZE}; i++)
        stored[i] = buf[hit + {len(MAGIC)} + i];
    memset(buf + hit + {len(MAGIC)}, 0, {DIGEST_SIZE});
    CPyProtect_Sha256(buf, (size_t)size, calc);
    PyMem_Free(buf);

    for (i = 0; i < {DIGEST_SIZE}; i++)
        diff |= (unsigned char)(stored[i] ^ calc[i]);

    if (diff != 0) {{
        PyErr_SetString(PyExc_RuntimeError, "MyPyC-Protect: module failed its integrity check");
        return -1;
    }}
    return 0;
}}
"""


def has_block(path: str) -> bool:
    """True when ``path`` contains an integrity block."""
    try:
        with open(path, "rb") as f:
            return MAGIC in f.read()
    except OSError:
        return False


def install_stamp_hook(strip_after_link: bool = False) -> bool:
    """Make setuptools strip (optionally) then stamp every extension it builds.

    Stamping has to happen *after* the final link (and after any ``strip``),
    because both change the bytes being hashed.  The wrapper installed here
    therefore runs the post-link strip first when ``strip_after_link`` is true
    and only then writes the digest.  Extensions that carry no block --
    helper libraries, or a build that is not running at ``maximum`` or
    ``ultmaxazr`` -- are left alone by the stamping step.

    Returns False when setuptools is unavailable, so callers can report that
    the build will produce an unstamped module.
    """
    try:
        from setuptools.command.build_ext import build_ext
    except ImportError:
        return False

    if getattr(build_ext, "_mypyc_protect_stamp", False):
        if strip_after_link:
            build_ext._mypyc_protect_strip = True  # type: ignore[attr-defined]
        return True

    original = build_ext.build_extension

    def build_extension(self: Any, ext: Any) -> Any:
        result = original(self, ext)
        try:
            path = self.get_ext_fullpath(ext.name)
        except Exception:  # noqa: BLE001 - never fail the build over stamping
            path = None
        if path and os.path.exists(path):
            try:
                if getattr(build_ext, "_mypyc_protect_strip", False):
                    from mypycxazr.protect.toolchain import post_link_strip

                    post_link_strip(path)
                if has_block(path):
                    stamp(path)
            except Exception:  # noqa: BLE001 - never fail the build over stamping
                pass
        return result

    build_extension.__name__ = "build_extension"
    build_extension.__doc__ = original.__doc__
    build_ext.build_extension = build_extension  # type: ignore[method-assign]
    build_ext._mypyc_protect_stamp = True  # type: ignore[attr-defined]
    if strip_after_link:
        build_ext._mypyc_protect_strip = True  # type: ignore[attr-defined]
    return True
