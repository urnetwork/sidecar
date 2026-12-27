#!/usr/bin/env python3
"""Writes the reference tokenizer's ids of each corpus item, which the bench compares sidecar's own tokenizer with
(SafetyTokenizerParity): the text's own ids, without the two special tokens around it.

    python3 -I reference_ids.py <packages> <tokenizer.json> <ids file> <corpus file>...

<packages> holds Hugging Face's tokenizers 0.22.1. Run it in a container without a network.
"""
import json
import sys

sys.path.insert(0, sys.argv[1])
from tokenizers import Tokenizer  # noqa: E402

tokenizer = Tokenizer.from_file(sys.argv[2])
tokenizer.no_truncation()
tokenizer.no_padding()
with open(sys.argv[3], "w", encoding="utf-8") as out:
    for name in sys.argv[4:]:
        for line in open(name, encoding="utf-8"):
            item = json.loads(line)
            ids = tokenizer.encode(item["text"], add_special_tokens=False).ids
            out.write(json.dumps({"id": item["id"], "ids": ids}) + "\n")
