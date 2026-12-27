#!/usr/bin/env python3
"""Writes the vocabulary file of a safety classifier, which sidecar's own tokenizer reads (safety_bpe.go), from the
publisher's tokenizer.json, and refuses a tokenizer.json that sidecar's tokenizer would not follow whole.

    python3 -I make_vocabulary.py <tokenizer.json> <vocabulary file>

The file is a SentencePiece ModelProto of type BPE: the same pieces at the same ids, each normal piece's score the
negative of its place in the publisher's order of merges, so the list of merges itself is left out: this script checks
that the pieces alone give that list again, every pair in the same order. Nothing in it depends on when or where it runs.
"""
import json
import struct
import sys

SPACE = "\u2581"
GUARD = "ur-guard-1"
NORMAL, UNKNOWN, CONTROL, USER_DEFINED, BYTE = 1, 2, 3, 4, 6


def varint(value):
    out = bytearray()
    while value > 127:
        out.append(value & 127 | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def field(number, value):
    if isinstance(value, bytes):
        return varint(number << 3 | 2) + varint(len(value)) + value
    if isinstance(value, float):
        return varint(number << 3 | 5) + struct.pack("<f", value)
    return varint(number << 3) + varint(value)


def fail(why):
    sys.exit("make_vocabulary: " + why)


def preparation(normalizer):
    """The name of the preparation that safety_bpe.go runs for this normalizer, or a refusal."""
    escape = {"type": "Replace", "pattern": {"String": " "}, "content": SPACE}
    if normalizer == escape:
        return ""
    if normalizer["type"] != "Sequence":
        fail("a normalizer that safety_bpe.go does not run")
    regexes = lambda pairs: [{"type": "Replace", "pattern": {"Regex": a}, "content": b} for a, b in pairs]
    want = regexes([("\x1b\\[[0-9;:]*m", ""), ("\x1b\\\\|\x07", " "), ("\x1b\\][0-9]*;?", " "), ("\x1b", "")])
    for code in range(0x20, 0x7F):
        for base in (0xE0000, 0xE0110 - 0x20):
            want.append({"type": "Replace", "pattern": {"String": chr(base + code)}, "content": chr(code)})
    want.append({"type": "NFKC"})
    ranges = [(0xAD,), (0x180E,), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064), (0x2066, 0x2069), (0xFEFF,),
              (0xFE00, 0xFE0F), (0xE0000, 0xE007F), (0xE0100, 0xE01EF), (0x305,), (0x331, 0x338), (0x20D0, 0x20FF)]
    removed = "[" + "".join("-".join(chr(end) for end in pair) for pair in ranges) + "]"
    want += regexes([(removed, "")]) + [escape]
    if normalizer["normalizers"] != want:
        fail("a normalizer that is not the one safety_bpe.go runs as " + GUARD)
    return GUARD


def main():
    source, target = sys.argv[1:3]
    with open(source, encoding="utf-8") as file:
        tokenizer = json.load(file)
    model = tokenizer["model"]
    vocabulary = model["vocab"]
    if (model["type"], model["byte_fallback"], model["fuse_unk"], model["ignore_merges"], model["unk_token"]) != ("BPE", True, True, False, "<unk>"):
        fail("a model that is not BPE with byte fallback")
    if model.get("dropout") or model.get("continuing_subword_prefix") or model.get("end_of_word_suffix"):
        fail("a BPE with parts that safety_bpe.go does not run")
    if tokenizer["pre_tokenizer"] != {"type": "Metaspace", "replacement": SPACE, "prepend_scheme": "always", "split": True}:
        fail("a pre-tokenizer that is not Metaspace")
    name = preparation(tokenizer["normalizer"])
    single = [list(part)[0] for part in tokenizer["post_processor"]["single"]]
    ends = [part["SpecialToken"]["id"] for part in tokenizer["post_processor"]["single"] if "SpecialToken" in part]
    if single != ["SpecialToken", "Sequence", "SpecialToken"] or ends != ["<bos>", "<eos>"]:
        fail("a text that does not stand between <bos> and <eos>")

    pieces = [None] * len(vocabulary)
    for piece, id in vocabulary.items():
        pieces[id] = piece
    if None in pieces:
        fail("ids with a hole")
    kinds = [NORMAL] * len(pieces)
    for added in tokenizer["added_tokens"]:
        if pieces[added["id"]] != added["content"] or added["normalized"] or added["single_word"]:
            fail("an added token that safety_bpe.go would not find")
        kinds[added["id"]] = CONTROL if added["special"] else USER_DEFINED
    kinds[vocabulary["<unk>"]] = UNKNOWN
    for value in range(256):
        id = vocabulary.get("<0x%02X>" % value)
        if id is not None:
            kinds[id] = BYTE
        elif value > 127 or kinds[vocabulary.get(chr(value), 0)] != NORMAL:
            fail("no piece for the byte %d" % value)

    # the publisher's merges between normal pieces, which are the pairs that make a normal piece, one piece after the
    # other in the order of the ids, of one piece the longer left side first. The merges between runs of line breaks,
    # tabs and spaces never run: those runs are user-defined pieces, and a word holds at most one space symbol
    merges = [tuple(merge) if isinstance(merge, list) else tuple(merge.split(" ")) for merge in model["merges"]]
    merges = [(a, b) for a, b in merges if kinds[vocabulary[a + b]] == NORMAL]
    want = []
    for id, piece in enumerate(pieces):
        if kinds[id] != NORMAL:
            continue
        for cut in range(len(piece) - 1, 0, -1):
            a, b = piece[:cut], piece[cut:]
            if a in vocabulary and b in vocabulary:
                want.append((a, b))
    if merges != want:
        at = next((i for i, (a, b) in enumerate(zip(merges, want)) if a != b), min(len(merges), len(want)))
        fail("merges in another order, first at %d of %d: %r, not %r" % (at, len(merges), merges[at:at + 1], want[at:at + 1]))
    if any(kinds[vocabulary[side]] != NORMAL for merge in merges for side in merge):
        fail("a merge of a piece that is no normal one")

    out = bytearray()
    for id, piece in enumerate(pieces):
        body = field(1, piece.encode("utf-8")) + field(2, float(-id) if kinds[id] == NORMAL else 0.0)
        if kinds[id] != NORMAL:
            body += field(3, kinds[id])
        out += field(1, body)
    out += field(2, field(3, 2) + field(35, 1))
    out += field(3, (field(1, name.encode()) if name else b"") + field(3, 1) + field(4, 0) + field(5, 1))
    with open(target, "wb") as file:
        file.write(out)
    print("%d pieces, %d merges checked, preparation %r, %d bytes" % (len(pieces), len(merges), name, len(out)))


main()
