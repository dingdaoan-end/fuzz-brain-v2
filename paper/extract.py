import sys
from pypdf import PdfReader
r = PdfReader(r"D:\clone\fuzzing brain\paper\fuzzingbrain-v2.pdf")
out = []
for i, p in enumerate(r.pages):
    out.append(f"\n\n=== PAGE {i+1} ===\n")
    out.append(p.extract_text() or "")
txt = "".join(out)
open(r"D:\clone\fuzzing brain\paper\fuzzingbrain-v2.txt","w",encoding="utf-8").write(txt)
print("pages:", len(r.pages), "chars:", len(txt))
