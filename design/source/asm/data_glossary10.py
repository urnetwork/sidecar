# Appendix C glossary, tenth assembly (2026-11-06): data_glossary9.py plus the final meta review's terms
# (v10glossary.json, from the reconciler's orders/ASM.md, section 3). The cap rises from 5,000 to 5,250 words for this
# assembly: every new entry defines a term the new section text uses.
import runpy, pathlib, json
_here = pathlib.Path(__file__).parent
_G9 = runpy.run_path(str(_here / 'data_glossary9.py'))
_g = json.loads((_here / 'v10glossary.json').read_text())
_del = set(_g['delete'])
assert all(any(t == d for t, _, _ in _G9['GLOSSARY']) for d in _del), 'deleting a missing term'
assert all(any(t == r for t, _, _ in _G9['GLOSSARY']) for r in _g['replace']), 'replacing a missing term'
GLOSSARY = [r for r in _G9['GLOSSARY'] if r[0] not in _del]
GLOSSARY = [(t, *_g['replace'][t]) if t in _g['replace'] else (t, d, s) for t, d, s in GLOSSARY]
GLOSSARY += [tuple(a) for a in _g['add']]
# Owner decisions 909 and 911 (2026-11-25), the nineteenth fold: a member may hold several roles, the seven built in or
# a team's own (§7.5). The entry grows no longer, the glossary being at its cap.
_m = [t for t, _, _ in GLOSSARY].index('member')
assert GLOSSARY[_m][1].startswith('A user in a network with one role'), 'member entry moved'
GLOSSARY[_m] = ('member', "A user in a network holding one or more roles, the seven built in or a team's own.", '§7.5')
assert len({t for t, _, _ in GLOSSARY}) == len(GLOSSARY), 'duplicate glossary terms'
WORDS = sum(len((t + ' ' + d).split()) for t, d, _ in GLOSSARY)
# Owner decisions 816 and 817 (2026-12-01) raise the cap by exactly the words they add, 522, from 5,250 to 5,772:
# 28 terms for Community's local stores, their migrations and graces, and the apps' cloud wizard (507 words), and 15
# words in the evs, tiers and authorization log entries, which the decisions made untrue for Community.
# Owner decision 816's last round (answers 19-26, 2026-12-01) raises it by exactly the 59 words it adds net, from
# 5,772 to 5,831: four terms, pairing, the pairing number, paired islands and the listeners list (93 words), less
# the store row and the receiver row (34 words), which its answer 23 removed.
assert WORDS <= 5831, ('glossary over 5,831 words', WORDS)
# Owner decision 818 (2026-12-01) names the product sidecar, deprecating recURd: three entries say so, and `recURd`
# stays as an entry for its former name, which the decisions by number and the domain recurd.dev still carry. It raises
# the cap by exactly the 8 words that adds, from 5,831 to 5,839.
_G818 = {
    'RECORD.md': ("The separate design of sidecar's record semantics, an M0 deliverable.",
                  "The separate design of recURd's record semantics, an M0 deliverable."),
    'recURd': ("The former name of the sidecar product, the private record of agent work, deprecated by owner decision "
               "818.", "The private record of agent work, the product built on the sidecar."),
    'RS1-RS3': (None, None),
    'tag': ("A label such as `tag:sidecar` that policy grants on.", "A label such as `tag:recurd` that policy grants on."),
}
for _k, (_new, _old) in _G818.items():
    _i = [r[0] for r in GLOSSARY].index(_k)
    _t, _d, _s = GLOSSARY[_i]
    if _k == 'RS1-RS3':
        assert _d.startswith("recURd's three release stages: "), _d
        _new = "The sidecar product's" + _d[len("recURd's"):]
    else:
        assert _d == _old, (_k, _d)
    GLOSSARY[_i] = (_t, _new, _s)
WORDS = sum(len((t + ' ' + d).split()) for t, d, _ in GLOSSARY)
assert WORDS <= 5839, ('glossary over 5,839 words', WORDS)

# Current tiers and storage grace (§§20.4 and 20.7).
_TIERS = {'Community, Pro, Team': 'Community and Pro store locally. Team adds members and SSO. Every plan supports custom '
                         'domains.',
 'current store': "The hosted store on compute plans and Team; otherwise the network store, else the device's "
                  'island.',
 'lapse': 'A fall to Community without recorded customer cancellation. Only uncharged hosted storage gets 90 days, '
          'versus 30 when chosen.'}
GLOSSARY = [(term, _TIERS.get(term, meaning), section) for term, meaning, section in GLOSSARY]

# The words that a person reads, and the count that was a cap (owner decision 1515).
_BOT = "[DESIGN-UI.md's Bot area](DESIGN-UI.md#bot)"
_WORDS = {'agent': f' What a person reads follows harness, session, agent, as {_BOT} sets it.',
          'run': f" In what a person reads, a leading agent's run is a session ({_BOT})."}
_NEW = {'sidecar_clients': "A count of connected sidecar clients for URnetwork's own numbers. It was a cap until owner decision 1515."}
assert {t for t, _, _ in GLOSSARY} >= set(_WORDS) | set(_NEW)
GLOSSARY = [(t, _NEW.get(t, d + _WORDS.get(t, '')), s) for t, d, s in GLOSSARY]
WORDS = sum(len((t + ' ' + d).split()) for t, d, _ in GLOSSARY)
assert WORDS <= 5900, ('glossary over 5,900 words', WORDS)

# Key deliveries alone (owner decision 1598): MLS's words leave, and the key words say what §10 now does.
_GONE = {'0x0010', 'DS (Delivery Service)', 'epoch (MLS)', 'external commit', 'GroupInfo', 'KEK_e', 'KeyPackage', 'MLS', 'leaves rule'}
_KEYS = {
    'GenLink_g, GenWrap_e, LeafWrap': ('GenLink_g', 'The ladder link by which RK_g opens RK_{g-1}.', '§10.5'),
    'relay-only': ('relay-only', 'Never on a direct connection: edge clients, paired devices, shares and compute exits.', '§6.13'),
    'GKM': ('GKM', "Group key management: gkm, which stores each generation's wrapped keys and orders who makes the next one.", '§10.6'),
    'GroupForm': ('GroupForm', "A signed statement creating or re-forming a repo's group, naming the one before.", '§10.6'),
    'HeadCheck': ('HeadCheck', 'A peer RPC comparing auth pins, generations, ref heads and vetoes with another admitted sidecar.', '§6.4'),
    'readers(repo)': ('readers(repo)', 'The sidecars policy lets read a repo, each through per-generation wraps.', '§8.12'),
    'ReaderKey, ReaderWrap': ('ReaderKey, ReaderWrap', "A reader's signed X-Wing key, valid 7 days, and a KeyDelivery of RK_g to it.", '§10.5'),
    'key holders': ('key holders', 'The parties a generation is wrapped to: member devices, uncovered agents, live Delegations and '
                    'recovery keys.', '§10.5'),
    'soft state': ('soft state', 'Rebuildable Redis state outside the rdb bundles (leases, push sequences, verified caches), never a '
                   'commit point.', '§19.7'),
}
assert {t for t, _, _ in GLOSSARY} >= _GONE | set(_KEYS), (_GONE | set(_KEYS)) - {t for t, _, _ in GLOSSARY}
GLOSSARY = [_KEYS.get(t, (t, d, s)) for t, d, s in GLOSSARY if t not in _GONE]
WORDS = sum(len((t + ' ' + d).split()) for t, d, _ in GLOSSARY)
