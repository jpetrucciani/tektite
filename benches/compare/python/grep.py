#!/usr/bin/env python3
"""Python counterpart for examples/01_cli_grep.tek."""

import mmap, os, sys


def count_file(path: str, needle: bytes) -> int:
    if os.path.getsize(path) == 0:
        return 0
    with open(path, "rb") as f:
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            # Overlapping-equivalent byte scan matching count_matches semantics
            hits = 0
            pos = 0
            while True:
                idx = mm.find(needle, pos)
                if idx == -1:
                    break
                hits += 1
                pos = idx + 1
            return hits


def main() -> None:
    needle = sys.argv[1].encode()
    root = sys.argv[2]
    results = []
    for dirpath, _, filenames in os.walk(root):
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            n = count_file(p, needle)
            if n > 0:
                results.append((p, n))
    results.sort()
    for p, n in results:
        print(f"{p}: {n}")


if __name__ == "__main__":
    main()
