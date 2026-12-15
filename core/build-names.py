#!/usr/bin/env python3
"""Build core/names.txt, the name dictionary the masker uses to spot people's names in plain text.

Source: US Census Bureau 1990 name frequency files (public domain), from
https://www2.census.gov/topics/genealogy/1990surnames/  (dist.{female.first,male.first,all.last}).
Format, one name per line: "F name" / "L name"; a trailing "*" marks names that are also ordinary
English words (Mark, Grant, Brown), which need stronger evidence before they are masked.

  python3 core/build-names.py <dir with the dist.* files> [wordlist]
"""
import os
import sys

src = sys.argv[1]
words = {w.strip() for w in open(sys.argv[2] if len(sys.argv) > 2 else "/usr/share/dict/words")}
words = {w for w in words if w.islower()}


def load(fn, n):
    return [ln.split()[0].lower() for ln in open(os.path.join(src, fn)) if ln.strip()][:n]


# The wordlist is huge and calls "maria" and "jane" words. Very common first names count as names
# unless they really are everyday English (or everyday code) words.
EVERYDAY = set("""will mark grace may rose dawn hope joy faith grant chase art bill frank rich jack crystal
amber april june ruby pearl daisy ivy iris heather ginger summer autumn robin dale glen clay dean earl guy
gene max miles pat ray rusty sandy sky victor wade ward lane drew duke sunny angel christian carol penny
eve melody harmony olive hazel violet holly jasmine jade gay dick rob don major king page lance reed
carter mason cooper taylor long long see van star stormy september tuesday august ok an so in my le see
see do else son young sage rocky chance buck cliff colt dusty flint forest woody barb bea bee belle bird
carry case cherry coral dot ebony echo fern flora gale gem ginny golden honey ima kitty lark lily many
merry mini misty myrtle pansy poppy precious princess queen rain randy rod royal sherry star tiny vale
viola willow winter claude devin cody alexa ada nova""".split())
COMMON_LAST_OK = {"lee", "kim", "doe"}
top = set(load("dist.female.first", 300)) | set(load("dist.male.first", 300))
first = set(load("dist.female.first", 2500)) | set(load("dist.male.first", 1219))
last = set(load("dist.all.last", 12000))
here = os.path.dirname(os.path.abspath(__file__))
for ln in open(os.path.join(here, "names-extra.txt")):     # names the US lists miss
    kind, *names = ln.split()
    if kind in "FL":
        (first if kind == "F" else last).update(names)
        COMMON_LAST_OK |= set(names) if kind == "L" else set()
        top |= set(names) if kind == "F" else set()
COMMON_LAST_OK -= {"das", "oh", "lim", "joo", "shin", "yang", "chung"}
top -= {"raj", "noor", "jin", "li", "yan", "yi", "yu", "wei", "lei", "thi", "chen", "ming", "harsh", "bora", "sara"} - {"sara"}
out = os.path.join(here, "names.txt")
with open(out, "w") as f:
    for tag, names in (("F", first), ("L", last)):
        for n in sorted(names):
            if len(n) >= 2:
                amb = (n in EVERYDAY or (n in words and n not in top)) if tag == "F" else \
                    (n in words and n not in COMMON_LAST_OK)
                f.write(f"{tag} {n}{'*' if amb else ''}\n")
print(len(first), "first,", len(last), "last ->", out)
