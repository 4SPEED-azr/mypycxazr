"""Native ELF builder for C, C++ and C sources (Cython-style output).

``mypycxazr`` normally compiles typed Python modules.  This module adds the
other half: give it C/C++ sources and it builds a hardened ELF shared object
or executable with the same protection levels:

    python -m mypycxazr.native --ultmaxazr foo.c -o foo.so
    python -m mypycxazr.native --ultmaxazr foo.cpp --exe -o foo
    python -m mypycxazr.native --ultmaxazr pyext.c --python-module myext

For ``--python-module NAME`` the source must define ``PyInit_NAME`` using the
standard ``PyMODINIT_FUNC`` macro; the output is named like a Cython extension
(``NAME<EXT_SUFFIX>``) and the symbol is verified after linking.

The strongest level (``ultmaxazr``) applies every ELF hardening flag that the
actual toolchain accepts: stack protector, FORTIFY_SOURCE, branch protection
on ARM64, no unwind tables, hidden visibility, function/data sections,
RELRO/immediate binding/non-executable stack, section garbage collection and
a post-link strip of symbol tables, compiler comment and build-id.  LTO is
deliberately never enabled.
"""

from __future__ import annotations

import argparse
import glob
import os
import platform
import shlex
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from typing import Any

from mypycxazr.protect import toolchain
from mypycxazr.protect.options import (
    PROTECT_LEVELS,
    ProtectOptions,
    ProtectError,
    load_config,
)
from mypycxazr.protect.pipeline import resolve_build_options

C_SUFFIXES = (".c",)
CXX_SUFFIXES = (".cc", ".cpp", ".cxx", ".c++", ".C")

_PROBE_CACHE: dict[tuple[tuple[str, ...], str], bool] = {}


def _probe(argv: list[str], flag: str) -> bool:
    """True if the compiler driver accepts ``flag`` in a compile-only run."""
    key = (tuple(argv), flag)
    cached = _PROBE_CACHE.get(key)
    if cached is not None:
        return cached
    ok = False
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".c", delete=False) as f:
            f.write("int mypycxazr_probe = 0;\n")
            src = f.name
        try:
            proc = subprocess.run(
                argv + [flag, "-c", src, "-o", os.devnull],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            ok = proc.returncode == 0
        finally:
            os.unlink(src)
    except OSError:
        ok = False
    _PROBE_CACHE[key] = ok
    return ok


def _without_lto(argv: list[str]) -> list[str]:
    """Remove any LTO flag from a user-supplied compiler command."""
    return [a for a in argv if not a.startswith("-flto") and a != "-fuse-linker-plugin"]


def _compiler_argv(lang: str, override: str | None) -> list[str]:
    if override:
        return _without_lto(shlex.split(override))
    env = os.environ.get("CXX" if lang == "c++" else "CC")
    if env:
        return _without_lto(shlex.split(env))
    candidates = (
        ["clang++", "g++", "c++"] if lang == "c++" else ["clang", "gcc", "cc"]
    )
    for cand in candidates:
        path = shutil.which(cand)
        if path:
            return [path]
    raise SystemExit(
        f"error: no {'C++' if lang == 'c++' else 'C'} compiler found "
        f"(set CC/CXX or use --{'cxx' if lang == 'c++' else 'cc'})"
    )


def _compile_flags(prot: ProtectOptions, argv: list[str], pic: str) -> list[str]:
    flags = [pic, "-O3"]
    if prot.has("debug_reduction"):
        for f in ("-g0", "-fno-ident"):
            if _probe(argv, f):
                flags.append(f)
    if prot.has("symbol_visibility") and _probe(argv, "-fvisibility=hidden"):
        flags.append("-fvisibility=hidden")
    if prot.has("elite_hardening"):
        flags.extend(toolchain.discover_compiler_hardening(argv))
    return flags


def _link_flags(prot: ProtectOptions, argv: list[str], shared: bool) -> list[str]:
    flags: list[str] = ["-shared"] if shared else []
    if not shared and _probe(argv, "-pie"):
        flags.append("-pie")
    if prot.has("elf_hardening") or prot.has("elite_hardening"):
        for f in (
            "-Wl,-z,relro",
            "-Wl,-z,now",
            "-Wl,-z,noexecstack",
            "-Wl,--build-id=none",
        ):
            if _probe(argv, f):
                flags.append(f)
    if prot.has("elite_hardening"):
        flags.extend(f for f in toolchain.ELITE_LINK_FLAGS if _probe(argv, f))
    return flags


def _lang_for(path: str) -> str:
    _, ext = os.path.splitext(path)
    if ext in CXX_SUFFIXES:
        return "c++"
    return "c"


def _run(cmd: list[str], verbose: bool) -> int:
    if verbose:
        print("$ " + " ".join(shlex.quote(c) for c in cmd))
    return subprocess.run(cmd, check=False).returncode


def _dynamic_loader() -> str | None:
    """Path of the platform dynamic loader (needed to resolve __stack_chk_guard
    when linking hardened executables on some glibc/aarch64 setups)."""
    arch = platform.machine().lower()
    names = {
        "aarch64": "ld-linux-aarch64.so.1",
        "arm64": "ld-linux-aarch64.so.1",
        "x86_64": "ld-linux-x86-64.so.2",
        "amd64": "ld-linux-x86-64.so.2",
        "armv7l": "ld-linux-armhf.so.3",
        "armv6l": "ld-linux-armhf.so.3",
        "i686": "ld-linux.so.2",
        "i386": "ld-linux.so.2",
        "riscv64": "ld-linux-riscv64-lp64d.so.1",
        "ppc64le": "ld64.so.2",
        "s390x": "ld64.so.1",
    }
    name = names.get(arch)
    if not name:
        return None
    for pattern in (
        f"/lib/{arch}-linux-gnu/{name}",
        f"/lib64/{name}",
        f"/lib/{name}",
        f"/usr/lib/{arch}-linux-gnu/{name}",
        f"/usr/lib64/{name}",
        f"/usr/lib/{name}",
        f"/lib/*-linux-gnu/{name}",
        f"/usr/lib/*-linux-gnu/{name}",
    ):
        for path in sorted(glob.glob(pattern)):
            if os.path.isfile(path):
                return path
    return None


def _python_include_dirs() -> list[str]:
    dirs: list[str] = []
    paths = sysconfig.get_paths()
    for key in ("include", "platinclude"):
        d = paths.get(key)
        if d and d not in dirs:
            dirs.append(d)
    inc = sysconfig.get_config_var("INCLUDEPY")
    if inc and inc not in dirs:
        dirs.append(inc)
    return dirs


def _resolve_level(args: argparse.Namespace) -> ProtectOptions:
    cli_level = args.protect
    if args.ultmaxazr:
        cli_level = "ultmaxazr"
    try:
        prot = resolve_build_options(
            protect=cli_level,
            protect_strip=True if args.protect_strip else None,
            use_env=True,
        )
    except ProtectError as exc:
        raise SystemExit(f"error: {exc}")
    # This builder defaults to the strongest level when nothing was specified.
    if cli_level is None and not os.environ.get("MYPYC_PROTECT"):
        cfg = load_config(None, use_env=False)
        if cfg.level == "off":
            prot = ProtectOptions(
                level="ultmaxazr",
                strip=prot.strip,
                extra_features=prot.extra_features,
            )
    return prot


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mypycxazr-native",
        description="Compile C/C++/C sources into hardened ELF (Cython-style).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  mypycxazr-native --ultmaxazr foo.c -o foo.so\n"
            "  mypycxazr-native --ultmaxazr foo.cpp --exe -o foo\n"
            "  mypycxazr-native --ultmaxazr pyext.c --python-module myext\n"
            "LTO is never enabled."
        ),
    )
    p.add_argument("sources", nargs="+", help="C/C++ source files (.c .cc .cpp .cxx)")
    p.add_argument("-o", "--output", help="output ELF path")
    p.add_argument("--exe", action="store_true", help="build a PIE executable instead of a shared library")
    p.add_argument(
        "--python-module",
        nargs="?",
        const="auto",
        default=None,
        metavar="NAME",
        help="build a Python extension and require PyInit_NAME (name defaults from output/source)",
    )
    p.add_argument(
        "--protect",
        choices=PROTECT_LEVELS,
        default=None,
        help="protection level (default: ultmaxazr)",
    )
    p.add_argument("--ultmaxazr", action="store_true", help="alias for --protect=ultmaxazr")
    p.add_argument("--protect-strip", action="store_true", help="force debug-metadata reduction")
    p.add_argument("--strip", dest="force_strip", action="store_true", help="always strip the output")
    p.add_argument("--no-strip", action="store_true", help="do not strip the output")
    p.add_argument("-I", dest="includes", action="append", default=[], help="include directory")
    p.add_argument("-D", dest="defines", action="append", default=[], help="macro definition")
    p.add_argument("-L", dest="libdirs", action="append", default=[], help="library directory")
    p.add_argument("-l", dest="libs", action="append", default=[], help="library to link")
    p.add_argument("--std", help="language standard, e.g. c11 or c++17")
    p.add_argument("--cc", help="C compiler command")
    p.add_argument("--cxx", help="C++ compiler command")
    p.add_argument("--verbose", action="store_true", help="print commands")
    return p


def _derive_python_name(args: argparse.Namespace, output: str | None) -> str:
    if args.python_module not in (None, "auto"):
        return str(args.python_module)
    if output:
        stem = os.path.basename(output)
        ext_suffix = sysconfig.get_config_var("EXT_SUFFIX") or ".so"
        for suf in (ext_suffix, ".so"):
            if stem.endswith(suf):
                stem = stem[: -len(suf)]
                break
        if stem:
            return stem
    return os.path.splitext(os.path.basename(args.sources[0]))[0]


def build(args: argparse.Namespace) -> int:
    prot = _resolve_level(args)
    sources = []
    for src in args.sources:
        if not os.path.isfile(src):
            raise SystemExit(f"error: source not found: {src}")
        sources.append(src)

    exe = bool(args.exe)
    py_module: str | None = None
    if args.python_module is not None:
        if exe:
            raise SystemExit("error: --exe and --python-module are mutually exclusive")
        py_module = _derive_python_name(args, args.output)

    shared = not exe
    if args.output:
        output = args.output
    elif py_module:
        ext_suffix = sysconfig.get_config_var("EXT_SUFFIX") or ".so"
        output = py_module + ext_suffix
    elif exe:
        output = "a.out"
    else:
        output = "libout.so"

    out_dir = os.path.dirname(os.path.abspath(output))
    if not os.path.isdir(out_dir):
        raise SystemExit(f"error: output directory does not exist: {out_dir}")

    langs = [_lang_for(s) for s in sources]
    uses_cxx = "c++" in langs
    cc_argv = _compiler_argv("c", args.cc)
    cxx_argv = _compiler_argv("c++", args.cxx) if uses_cxx else None

    includes: list[str] = []
    for inc in list(args.includes) + (_python_include_dirs() if py_module else []):
        if inc not in includes:
            includes.append(inc)
    defines = list(args.defines)

    tempdir = tempfile.mkdtemp(prefix="mypycxazr-")
    objects: list[str] = []
    try:
        for idx, (src, lang) in enumerate(zip(sources, langs)):
            argv = cxx_argv if lang == "c++" else cc_argv
            assert argv is not None
            pic = "-fPIC" if shared else "-fPIE"
            obj = os.path.join(tempdir, f"obj{idx}.o")
            cmd = list(argv)
            cmd += _compile_flags(prot, argv, pic)
            if args.std:
                if _probe(argv, f"-std={args.std}"):
                    cmd.append(f"-std={args.std}")
            for inc in includes:
                cmd.append(f"-I{inc}")
            for d in defines:
                cmd.append(f"-D{d}")
            cmd += ["-c", src, "-o", obj]
            rc = _run(cmd, args.verbose)
            if rc != 0:
                raise SystemExit(f"error: compilation failed for {src} (exit {rc})")
            objects.append(obj)

        linker = cxx_argv if uses_cxx else cc_argv
        assert linker is not None
        link_cmd = list(linker)
        link_cmd += _link_flags(prot, linker, shared)
        link_cmd += objects
        for d in args.libdirs:
            link_cmd.append(f"-L{d}")
        for lib in args.libs:
            link_cmd.append(f"-l{lib}")
        link_cmd += ["-o", output]
        rc = _run(link_cmd, args.verbose)
        if rc != 0 and not shared and "-fstack-protector-strong" in _compile_flags(
            prot, linker, "-fPIE"
        ):
            loader = _dynamic_loader()
            if loader:
                if args.verbose:
                    print(f"# retrying link with explicit loader: {loader}")
                retry_cmd = link_cmd[:-2] + [loader, "-o", output]
                rc = _run(retry_cmd, args.verbose)
        if rc != 0:
            raise SystemExit(f"error: link failed (exit {rc})")
    finally:
        shutil.rmtree(tempdir, ignore_errors=True)

    if py_module is not None:
        marker = b"PyInit_" + py_module.encode("utf-8")
        try:
            with open(output, "rb") as f:
                blob = f.read()
        except OSError as exc:
            raise SystemExit(f"error: cannot read output: {exc}")
        if marker not in blob:
            raise SystemExit(
                f"error: {marker.decode()} not found in {output}; "
                f"define PyInit_{py_module} with PyMODINIT_FUNC"
            )

    stripped = False
    if not args.no_strip and (prot.has("elite_hardening") or args.force_strip):
        stripped = toolchain.post_link_strip(output)

    if args.verbose:
        print(f"level: {prot.describe()}")
        print(f"output: {output}")
        print(f"stripped: {stripped}")
    else:
        print(output)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        return build(args)
    except ProtectError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
