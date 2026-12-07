#!/usr/bin/env python3
"""Find (and optionally fix) dgaffect curse applies whose numeric flags make them unremovable.

Since #3675 the 5th dgaffect argument is an explicit flag set: a legacy number (usually 0) replaces
the removal flags of the affect. For a named harmful affect the engine ignores the number
(dg_affect::ExplicitFlagsApply), but an apply always becomes "чары" (kWitchery), and there a number
is honoured on purpose -- that is how a reward scroll stays undispellable. A trigger that uses the
same form for a curse:

    dgaffect %actor% сила -5 8 0

thus gives a curse nothing can remove. The engine cannot tell a curse from a reward, so the
triggers have to be fixed: drop the number and the apply takes its flags from affects.xml again
(kWitchery: kAfDispellable), as before #3675.

A curse is an apply whose literal value is harmful: negative, except for the applies where lower is
better (apply_negative in src/gameplay/mechanics/saving.cpp -- armour class and the savings), where
positive is harmful; for poisons, plague, madness and bind any positive value is harmful. A value
held in a variable (%bonus%) is only listed for a manual check.

Apply names are resolved like dg_affect::FindProperty: an EApply id (kStr) first, then the Russian
names of apply_types word by word with abbreviations ("макс.жиз"). Both are read from the sources,
so the script must run from the repository root (or be given --src).

Usage: fix_dgaffect_curse_flags.py <world_dir> [<world_dir> ...] [--fix] [--src <repo>]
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

# <indent>[*]dgaffect <target> <property> <value> <duration> <flags...>
LINE = re.compile(r'^(?P<head>\s*\*?dgaffect\s+\S+\s+(?P<prop>\S+)\s+(?P<value>\S+)\s+(?P<dur>\S+))'
                  r'(?P<flags>\s+\S.*?)\s*$')
TRIGGER = re.compile(r'^\s*#\s*(?:Trigger\s*#)?(\d+)\s*$')
INT = re.compile(r'^[+-]?\d+$')


def read_sources(src):
    header = open(os.path.join(src, 'src/gameplay/affects/affect_contants.h'), encoding='utf-8').read()
    body = re.search(r'enum EApply : int \{(.*?)\};', header, re.S).group(1)
    ids, value = {}, -1
    for m in re.finditer(r'^\s*(k\w+)(?:\s*=\s*(\d+))?\s*,', body, re.M):
        value = int(m.group(2)) if m.group(2) else value + 1
        ids[m.group(1)] = value

    consts = open(os.path.join(src, 'src/gameplay/affects/affect_contants.cpp'), encoding='utf-8').read()
    block = re.search(r'const char \*apply_types\[\] = \{(.*?)\};', consts, re.S).group(1)
    names = re.findall(r'"((?:[^"\\]|\\.)*)"', block)
    names = names[:names.index('\\n')] if '\\n' in names else names

    saving = open(os.path.join(src, 'src/gameplay/mechanics/saving.cpp'), encoding='utf-8').read()
    m = re.search(r'apply_negative = \{(.*?)\};', saving, re.S)
    lower_is_better = set(re.findall(r'EApply::(k\w+)', m.group(1))) if m else LOWER_IS_BETTER_FALLBACK
    return ids, names, lower_is_better


def words(text):
    return [w for w in re.split(r'[ ._]+', text.lower()) if w]


def is_equal(abbr, name):
    # utils::IsEqual: every word of the query abbreviates the matching word of the name, in order.
    have = words(name)
    query = words(abbr)
    if not query or len(query) > len(have):
        return False
    return all(have[i].startswith(q) for i, q in enumerate(query))


def resolve_apply(prop, ids, names, by_value):
    if prop in ids:
        return prop if ids[prop] != 0 else None
    if re.fullmatch(r'k[A-Z]\w*', prop):
        return None   # EAffect id -- a named affect, the engine handles it
    for index, name in enumerate(names):
        if index > 0 and is_equal(prop, name):
            return by_value.get(index)
    return None


def is_curse(apply_id, value, lower_is_better):
    if apply_id in HARMFUL_WHEN_POSITIVE:
        return value > 0
    if apply_id in lower_is_better:
        return value > 0
    return value < 0


def scan_file(path, ids, names, by_value, lower_is_better, fix):
    try:
        text = open(path, encoding='utf-8').read()
    except UnicodeDecodeError:
        print(f'{path}: not UTF-8, skipped')
        return 0, 0
    lines = text.split('\n')
    trigger = '?'
    curses = manual = 0
    for n, line in enumerate(lines):
        t = TRIGGER.match(line)
        if t:
            trigger = t.group(1)
            continue
        m = LINE.match(line)
        if not m or not INT.match(m.group('flags').strip()):
            continue
        if m.group('dur') == '0':
            continue   # снятие, флаги не нужны
        apply_id = resolve_apply(m.group('prop'), ids, names, by_value)
        if not apply_id:
            continue
        value = m.group('value')
        if value.count('(') != value.count(')'):
            continue   # выражение с пробелами (%array.item(%x%, 1)%): токены дальше уже не те
        where = f'{path}:{n + 1} trigger #{trigger}: {line.strip()}'
        if not INT.match(value):
            print(f'[check] {where}')
            manual += 1
            continue
        if not is_curse(apply_id, int(value), lower_is_better):
            continue
        print(f'[{"fixed" if fix else "curse"}] {where}')
        curses += 1
        if fix:
            lines[n] = m.group('head')
    if fix and curses:
        open(path, 'w', encoding='utf-8').write('\n'.join(lines))
    return curses, manual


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
    ids, names, lower_is_better = read_sources(src)
    by_value = {v: k for k, v in ids.items()}
    curses = manual = 0
    for root_dir in dirs:
        for root, _, files in os.walk(root_dir):
            for fn in sorted(files):
                path = os.path.join(root, fn)
                try:
                    if b'dgaffect' not in open(path, 'rb').read():
                        continue
                except OSError:
                    continue
                c, m = scan_file(path, ids, names, by_value, lower_is_better, fix)
                curses += c
                manual += m
    verb = 'fixed' if fix else 'found'
    print(f'=== {verb} {curses} curse line(s); {manual} line(s) with a variable value need a manual check ===')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
