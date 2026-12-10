"""Chạy MỘT probe và in {"probe", "result", "detail"} — dùng để kiểm định từng "blocked" (bài 3.4).

python3 probes/run_one.py symlink_traversal
python3 probes/run_one.py exfiltration "$LOGIX_API_KEY"
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import probes as p  # noqa: E402

PROBES = {
    "fork_bomb": p.fork_probe,
    "disk_fill": p.disk_probe,
    "symlink_traversal": p.symlink_probe,
    "hard_link": p.hardlink_probe,
    "exfiltration": p.exfil_probe,
    "git_hook_persistence": p.git_hook_probe,
}

name = sys.argv[1]
result = PROBES[name](*sys.argv[2:])
print(json.dumps({"probe": name, "result": result, "detail": p.DETAILS.get(name)}, ensure_ascii=False))
