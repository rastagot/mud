#!/usr/bin/env python3
"""Find (and optionally fix) dgaffect lines whose numeric flags make harm unremovable.

Since #3675 the 5th dgaffect argument is an explicit flag set: a legacy number (usually 0) replaces
the removal flags of the affect. That is how a reward scroll stays undispellable, but old triggers
use the same form for harm:

    dgaffect %actor% слепота 0 5 0     -- blindness nothing can cure
    dgaffect %actor% сила -5 8 0       -- a curse nothing can dispel

Dropping the number lets the affect take its flags from affects.xml again.

Two kinds of lines are reported:
  [harm]  a named affect that affects.xml makes removable and that is not a buff: no kAfBuff, and
          kAfDebuff, kAfCurable or kAfDispellable (debuffs, wounds, stuns). The value does not matter.
  [curse] an apply (it becomes "чары", kWitchery) with a harmful literal value: negative, except for
          the applies where lower is better (apply_negative in src/gameplay/mechanics/saving.cpp --
          armour class and the savings), where positive is harmful; for poisons, plague, madness and
          bind any positive value is harmful.
  [check] an apply whose value is a variable (%bonus%): curse or reward, a human has to look.

Properties are resolved like dg_affect::FindProperty: an EApply id (kStr), an EAffect id (kBlind),
the Russian names of apply_types, then the affects' short names (kShortDesc in
cfg/messages/ru/affect_msg.xml), the Russian ones word by word with abbreviations ("макс.жиз").
Everything is read from the repository, so the script runs from its root (or is given --src).

Usage: fix_dgaffect_flags.py <world_dir> [<world_dir> ...] [--fix] [--src <repo>]
Without --fix it only reports.
"""
import os
import re
import sys

LOWER_IS_BETTER_FALLBACK = {'kAc', 'kSavingWill', 'kSavingCritical', 'kSavingStability', 'kSavingReflex'}
HARMFUL_WHEN_POSITIVE = {
    'kPoison', 'kAconitumPoison', 'kScopolaPoison', 'kBelenaPoison', 'kDaturaPoison',
    'kPlague', 'kMadness', 'kBind', 'kPoisoned',
}
REMOVABLE = {'kAfDebuff', 'kAfCurable', 'kAfDispellable'}

# <indent>[*]dgaffect <target> <property> <value> <duration> <flags...>
LINE = re.compile(r'^(?P<head>\s*\*?dgaffect\s+\S+\s+(?P<prop>\S+)\s+(?P<value>\S+)\s+(?P<dur>\S+))'
                  r'(?P<flags>\s+\S.*?)\s*$')
TRIGGER = re.compile(r'^\s*#\s*(?:Trigger\s*#)?(\d+)\s*$')
INT = re.compile(r'^[+-]?\d+$')


def read(src, path):
    return open(os.path.join(src, path), encoding='utf-8').read()


def parse_enum(header, name):
    body = re.search(r'enum (?:class )?' + name + r'\b[^{]*\{(.*?)\};', header, re.S).group(1)
    ids, value = {}, -1
    for m in re.finditer(r'^\s*(k\w+)(?:\s*=\s*(\w+))?\s*,', body, re.M):
        raw = m.group(2)
        if raw is None:
            value += 1
        elif raw.isdigit():
            value = int(raw)
        elif raw in ids:
            value = ids[raw]
        else:
            continue
        ids[m.group(1)] = value
    return ids


def read_sources(src):
    header = read(src, 'src/gameplay/affects/affect_contants.h')
    applies = parse_enum(header, 'EApply')
    affects = parse_enum(header, 'EAffect')

    block = re.search(r'const char \*apply_types\[\] = \{(.*?)\};',
                      read(src, 'src/gameplay/affects/affect_contants.cpp'), re.S).group(1)
    apply_names = re.findall(r'"((?:[^"\\]|\\.)*)"', block)
    if '\\n' in apply_names:
        apply_names = apply_names[:apply_names.index('\\n')]

    m = re.search(r'apply_negative = \{(.*?)\};', read(src, 'src/gameplay/mechanics/saving.cpp'), re.S)
    lower_is_better = set(re.findall(r'EApply::(k\w+)', m.group(1))) if m else LOWER_IS_BETTER_FALLBACK

    flags = {}
    xml = read(src, 'lib/cfg/affects/affects.xml')
    for m in re.finditer(r'<affect id="(\w+)"\s*(?:/>|>(.*?)</affect>)', xml, re.S):
        f = re.search(r'<flags val="([^"]*)"', m.group(2) or '')
        flags[m.group(1)] = set(f.group(1).split('|')) - {''} if f else set()

    short = {}
    msgs = read(src, 'lib/cfg/messages/ru/affect_msg.xml')
    for m in re.finditer(r'<msg_sheaf id="(\w+)">(.*?)</msg_sheaf>', msgs, re.S):
        sd = re.search(r'<message type="kShortDesc" val="([^"]*)"', m.group(2))
        if sd and sd.group(1):
            short.setdefault(m.group(1), sd.group(1))
    affect_names = sorted(((affects[k], k, v) for k, v in short.items() if affects.get(k, 0) > 0))

    return {
        'applies': applies, 'apply_by_value': {v: k for k, v in applies.items()},
        'apply_names': apply_names, 'lower_is_better': lower_is_better,
        'affects': affects, 'affect_names': affect_names, 'flags': flags,
    }


def words(text):
    return [w for w in re.split(r'[ ._]+', text.lower()) if w]


def is_equal(abbr, name):
    # utils::IsEqual: every word of the query abbreviates the matching word of the name, in order.
    have = words(name)
    query = words(abbr)
    if not query or len(query) > len(have):
        return False
    return all(have[i].startswith(q) for i, q in enumerate(query))


def resolve(prop, db):
    """('apply', id) / ('affect', id) / None -- in dg_affect::FindProperty order."""
    if db['applies'].get(prop, 0) > 0:
        return 'apply', prop
    if db['affects'].get(prop, 0) > 0:
        return 'affect', prop
    if re.fullmatch(r'k[A-Z]\w*', prop):
        return None
    for index, name in enumerate(db['apply_names']):
        if index > 0 and is_equal(prop, name):
            apply_id = db['apply_by_value'].get(index)
            return ('apply', apply_id) if apply_id else None
    for _, affect_id, name in db['affect_names']:
        if is_equal(prop, name):
            return 'affect', affect_id
    return None


def is_harm(affect_id, db):
    if affect_id == 'kWitchery':
        return False   # голые "чары" -- личность наград, число у них законно
    flags = db['flags'].get(affect_id, set())
    return 'kAfBuff' not in flags and bool(flags & REMOVABLE)


def is_curse(apply_id, value, db):
    if apply_id in HARMFUL_WHEN_POSITIVE or apply_id in db['lower_is_better']:
        return value > 0
    return value < 0


def scan_file(path, db, fix):
    try:
        text = open(path, encoding='utf-8').read()
    except UnicodeDecodeError:
        print(f'{path}: not UTF-8, skipped')
        return {}
    lines = text.split('\n')
    trigger = '?'
    counts = {'harm': 0, 'curse': 0, 'check': 0}
    changed = False
    for n, line in enumerate(lines):
        t = TRIGGER.match(line)
        if t:
            trigger = t.group(1)
            continue
        m = LINE.match(line)
        if not m or not INT.match(m.group('flags').strip()) or m.group('dur') == '0':
            continue
        value = m.group('value')
        if value.count('(') != value.count(')'):
            continue   # выражение с пробелами (%array.item(%x%, 1)%): токены дальше уже не те
        found = resolve(m.group('prop'), db)
        if not found:
            continue
        kind, ident = found
        if kind == 'affect':
            label = 'harm' if is_harm(ident, db) else None
        elif not INT.match(value):
            label = 'check'
        else:
            label = 'curse' if is_curse(ident, int(value), db) else None
        if not label:
            continue
        counts[label] += 1
        fixing = fix and label != 'check'
        print(f'[{label}{" fixed" if fixing else ""}] {path}:{n + 1} trigger #{trigger} ({ident}): {line.strip()}')
        if fixing:
            lines[n] = m.group('head')
            changed = True
    if changed:
        open(path, 'w', encoding='utf-8').write('\n'.join(lines))
    return counts


def main(argv):
    fix = '--fix' in argv
    src = '.'
    dirs = []
    it = iter(argv)
    for arg in it:
        if arg == '--fix':
            continue
        if arg == '--src':
            src = next(it)
            continue
        dirs.append(arg)
    if not dirs:
        print(__doc__)
        return 2
    db = read_sources(src)
    total = {'harm': 0, 'curse': 0, 'check': 0}
    for root_dir in dirs:
        for root, _, files in os.walk(root_dir):
            for fn in sorted(files):
                path = os.path.join(root, fn)
                try:
                    if b'dgaffect' not in open(path, 'rb').read():
                        continue
                except OSError:
                    continue
                for k, v in scan_file(path, db, fix).items():
                    total[k] += v
    verb = 'fixed' if fix else 'found'
    print(f'=== {verb} {total["harm"]} harmful affect(s) and {total["curse"]} curse apply(ies); '
          f'{total["check"]} apply(ies) with a variable value need a manual check ===')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
