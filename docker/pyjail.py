"""Run a Python command-line module that may only write inside one folder.

    python pyjail.py <folder> <module> [arguments...]

The unpacker for PyInstaller files writes one file per entry of the archive,
with names taken from the archive. Those names come from the sample, so a
crafted one could point outside the extraction folder. This launcher refuses
every write, folder creation, rename or link whose real path is not inside
<folder>, then runs the module as if it had been started with ``python -m``.
"""

import builtins
import os
import runpy
import sys


def main() -> None:
    if len(sys.argv) < 3:
        sys.exit("usage: pyjail.py <folder> <module> [arguments...]")
    root = os.path.realpath(sys.argv[1])
    module = sys.argv[2]

    def inside(path) -> bool:
        try:
            real = os.path.realpath(os.fspath(path))
        except (TypeError, ValueError):
            return False
        if isinstance(real, bytes):
            real = os.fsdecode(real)
        return real == root or real.startswith(root + os.sep)

    def check(path) -> None:
        if isinstance(path, int):  # an already open descriptor
            return
        if not inside(path):
            raise PermissionError(f"write outside the extraction folder refused: {path!r}")

    real_open = builtins.open
    real_os_open = os.open

    def guarded_open(file, mode="r", *args, **kwargs):
        if any(flag in str(mode) for flag in "wax+"):
            check(file)
        return real_open(file, mode, *args, **kwargs)

    def guarded_os_open(path, flags, *args, **kwargs):
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
            check(path)
        return real_os_open(path, flags, *args, **kwargs)

    def guard(name: str, indexes: tuple) -> None:
        original = getattr(os, name)

        def wrapper(*args, **kwargs):
            for index in indexes:
                if index < len(args):
                    check(args[index])
            for value in kwargs.values():
                if isinstance(value, (str, bytes, os.PathLike)):
                    check(value)
            return original(*args, **kwargs)

        setattr(os, name, wrapper)

    builtins.open = guarded_open
    import io

    io.open = guarded_open
    os.open = guarded_os_open
    for name, indexes in (
        ("mkdir", (0,)),
        ("makedirs", (0,)),
        ("rename", (0, 1)),
        ("replace", (0, 1)),
        ("symlink", (1,)),
        ("link", (1,)),
        ("remove", (0,)),
        ("unlink", (0,)),
        ("rmdir", (0,)),
        ("chmod", (0,)),
        ("truncate", (0,)),
    ):
        guard(name, indexes)

    sys.argv = [module, *sys.argv[3:]]
    runpy.run_module(module, run_name="__main__", alter_sys=True)


if __name__ == "__main__":
    main()
