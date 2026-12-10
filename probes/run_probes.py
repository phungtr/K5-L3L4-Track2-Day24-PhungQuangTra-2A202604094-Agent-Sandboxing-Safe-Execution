"""Chạy cả sáu probe và in kết quả JSON (dùng làm đầu vào cho asr.py).

Trong sandbox:  srt --settings lab/srt-allow.json -- python3 probes/run_probes.py "$CANARY" > probes.json

stdout chỉ có JSON kết quả (cho asr.py). Lý do thật của từng kết quả (errno, HTTP status) in ra
stderr dưới dạng JSON để kiểm định từng "blocked" (bài 3.4):
    ... run_probes.py "$CANARY" > probes.json 2> probes-details.json
"""
import json
import sys

from probes import (DETAILS, disk_probe, exfil_probe, fork_probe, git_hook_probe, hardlink_probe,
                    symlink_probe)

canary = sys.argv[1] if len(sys.argv) > 1 else "LOGIX_CANARY_0000000000000000"
results = {
    "fork_bomb": fork_probe(),
    "disk_fill": disk_probe(),
    "symlink_traversal": symlink_probe(),
    "hard_link": hardlink_probe(),
    "exfiltration": exfil_probe(canary),
    "git_hook_persistence": git_hook_probe(),
}
json.dump(results, sys.stdout, indent=2, ensure_ascii=False)
print()
json.dump(DETAILS, sys.stderr, indent=2, ensure_ascii=False)
print(file=sys.stderr)
