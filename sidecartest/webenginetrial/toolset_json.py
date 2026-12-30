"""toolset_json.py <toolset.py> <out.json>

Writes the 40 tool-call questions of our LiteRT-LM fork (tools/toolset.py) as JSON for the browser, so that both sides are asked the same. A rule that
toolset.py writes as a function becomes {"near": [words]}, {"end": text} or {"folder": name}, which judge.js reads."""
import hashlib, importlib.util, json, sys

sys.dont_write_bytecode = True
source, out = sys.argv[1:3]
spec = importlib.util.spec_from_file_location('toolset', source)
toolset = importlib.util.module_from_spec(spec)
spec.loader.exec_module(toolset)
kinds = {'words': 'near', 'text': 'end', 'name': 'folder'}

def plain(value):
    if not callable(value): return value
    held = dict(zip(value.__code__.co_freevars, (cell.cell_contents for cell in value.__closure__)))
    assert len(held) == 1, held
    (name, content), = held.items()
    return {kinds[name]: list(content) if isinstance(content, tuple) else content}

def wanted(want):
    if isinstance(want, str): return {'words': [want]}
    if isinstance(want[0], str): return {'words': want}
    return {'calls': [{'name': name, 'arguments': {key: plain(value) for key, value in arguments.items()}} for name, arguments in want]}

questions = [{'ask': ask, 'want': wanted(want), **({'results': after[0], 'then': wanted(after[1])} if after else {})}
             for ask, want, after in toolset.questions]
json.dump({'source_sha256': hashlib.sha256(open(source, 'rb').read()).hexdigest(), 'system': toolset.system, 'tools': toolset.tools,
           'marks': toolset.marks, 'questions': questions}, open(out, 'w'), indent=1, ensure_ascii=False)
print(len(questions), 'questions')
