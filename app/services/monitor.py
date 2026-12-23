"""Read only local aggregate process and established TCP counts, without command lines."""
import os
import sys
from pathlib import Path


def activity(root=Path("/proc")):
    if sys.platform != "linux" or os.getenv("CYBERFORGE_SAMPLE") == "1":
        return None
    result = {"processes": None, "tcp_established": None}
    try:
        result["processes"] = sum(p.name.isdigit() for p in root.iterdir())
    except OSError:
        pass
    total = 0
    for name in ("tcp", "tcp6"):
        try:
            with (root / "net" / name).open(encoding="ascii", errors="replace") as stream:
                for line in stream:
                    fields = line.split()
                    if len(fields) > 3 and fields[3] == "01":
                        total += 1
        except FileNotFoundError:
            if name == "tcp6":
                continue
            return result
        except OSError:
            return result
    result["tcp_established"] = total
    return result
