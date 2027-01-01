#!/usr/bin/env python3
"""Keeps every string translated, whoever or whatever changed it. See CONTRIBUTING.md.

  localize.py check           the catalogs are complete, valid and have nothing unused
  localize.py todo            writes what needs translating to build/localize/todo.json
  localize.py add FILE...     checks and merges translations: {language: {key: text}}
  localize.py prune           removes strings the code no longer has
  localize.py build           Xcode runs this at the end of both apps' builds: check, plus
                              anything the compiler found that isn't in the catalog

Needs only Python 3.9 and no packages.
"""
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

APP = Path(__file__).resolve().parent.parent
FOLDER = APP / "Localization"
CATALOG = FOLDER / "Localizable.xcstrings"
WORK = APP / "build" / "localize"
GUIDE = "CONTRIBUTING.md"
LANGUAGES = "de fr es pt-BR it ro ja ko zh-Hans zh-Hant ru pl hu el ar fa tr".split()

# Never translated.
NAMES = ["wDNS+", "wDNS", "wBlock", "iCloud", "Safari", "VPN", "DNS"]
# Settings that other texts mention by name. A translation has to use the same words.
QUOTED = ["Work with VPNs"]

PLACEHOLDER = re.compile(r"%(?:(\d+)\$)?(@|lld|llu|lf|d)")
VARIABLE = re.compile(r"\$\{\w+\}")
LINK = re.compile(r"https?://[^\s)]+")


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def save(path, data):
    """The way Xcode writes it, so its own edits don't reformat the file."""
    data["strings"] = {k: data["strings"][k] for k in sorted(data["strings"], key=lambda k: (k.lower(), k))}
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, separators=(",", " : ")) + "\n", encoding="utf-8")


def texts(entry, language):
    """What a language has for a string: one text, or several phrases for Siri."""
    found = entry.get("localizations", {}).get(language, {})
    if "stringSet" in found:
        return found["stringSet"]["values"]
    return [found["stringUnit"]["value"]] if "stringUnit" in found else []


def english(key, entry):
    return (texts(entry, "en") or [key])[0]


def needs_translation(key):
    """Not when there are no words left in it, like "%@ · %@"."""
    return bool(re.search(r"[^\W\d_]", VARIABLE.sub("", PLACEHOLDER.sub("", key))))


def arguments(text):
    found = PLACEHOLDER.finditer(text.replace("%%", ""))
    return sorted((m[1] or str(i), m[2]) for i, m in enumerate(found, 1))


def problems_in(key, source, text, quoted):
    """What's wrong with one translation. `quoted` is {English name: this language's}."""
    if not isinstance(text, str) or not text.strip():
        return ["is empty"]
    found = []
    if arguments(text) != arguments(source):
        found.append("placeholders don't match (number them, %1$@ and %2$lld, if the order changes)")
    if Counter(VARIABLE.findall(text)) != Counter(VARIABLE.findall(source)):
        found.append("${...} doesn't match")
    if "inflect" in text or "^[" in text:
        found.append("leave out ^[...](inflect: true) and write something right for every number")
    if text.count("**") != source.count("**") or text.count("\n") != source.count("\n"):
        found.append("bold marks or line breaks don't match")
    if sorted(LINK.findall(text)) != sorted(LINK.findall(source)):
        found.append("a link changed")
    if "—" in text and "—" not in source:
        found.append("has an em dash")
    found += [f"keep {name} as it is" for name in NAMES if name in source and name not in text]
    for name, translated in quoted.items():
        if key != name and name in source and translated and translated.lower() not in text.lower():
            found.append(f"call “{name}” “{translated}”, like the setting")
    return found


def quoted_names(strings, language, new=None):
    new = new or {}
    return {q: new.get(q) or (texts(strings[q], language) or [None])[0] for q in QUOTED if q in strings or q in new}


def swift_source():
    skip = ("build/", "Tests/", "TestsIOS/", "scripts/")
    files = [p for p in APP.rglob("*.swift") if not str(p.relative_to(APP)).startswith(skip)]
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted(files))


def unused(strings):
    """Strings no code has any more. Changing the English makes a new string, so
    the old one turns up here."""
    source = swift_source()
    gone = []
    for key in strings:
        text = key.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("%%", "%")
        parts = re.split(r"%(?:\d+\$)?(?:@|lld|llu|lf|d)|\$\{\w+\}", text)
        # `\(...)` in the code is `%@` in the key.
        if not re.search('"' + r"\\\([^\n]*?\)".join(re.escape(p) for p in parts) + '"', source):
            gone.append(key)
    return gone


def check_catalogs():
    """[(file, problem)]"""
    found = []
    strings = load(CATALOG)["strings"]
    for path in sorted(FOLDER.glob("*.xcstrings")):
        entries = load(path)["strings"]
        for key, entry in entries.items():
            # Xcode also lists names and copyright lines from Info.plist, which stay in English.
            if path.name == "InfoPlist.xcstrings" and not key.endswith("UsageDescription"):
                continue
            if entry.get("shouldTranslate") is False or not needs_translation(english(key, entry)):
                continue
            missing = [l for l in LANGUAGES if not texts(entry, l)]
            if missing:
                found.append((path, f"“{key}” isn't translated into {', '.join(missing) if len(missing) < len(LANGUAGES) else 'any language'}"))
            for language in LANGUAGES:
                quoted = quoted_names(strings, language)
                for text in texts(entry, language):
                    found += [(path, f"{language}, “{key}” {p}") for p in problems_in(key, english(key, entry), text, quoted)]
    found += [(CATALOG, f"“{key}” isn't used any more. Run app/scripts/localize.py prune") for key in unused(strings)]
    return found


def compiled_strings():
    """Every string the compiler saw in this build, {table: {key: (file, line)}}."""
    root = Path(os.environ["PROJECT_TEMP_DIR"]) / (os.environ["CONFIGURATION"] + os.environ.get("EFFECTIVE_PLATFORM_NAME", ""))
    archs = set(os.environ["ARCHS"].split())
    seen = {}
    for path in root.glob("*.build/Objects-normal/*/*.stringsdata"):
        if path.parent.name not in archs or "Tests.build" in str(path):
            continue
        data = load(path)
        source = Path(data.get("source", ""))
        # Left over from a file that's gone, or was changed and isn't in this build.
        if not source.exists() or source.stat().st_mtime > path.stat().st_mtime:
            continue
        for table, items in data.get("tables", {}).items():
            for item in items:
                seen.setdefault(table, {})[item["key"]] = (str(source), item.get("location", {}).get("startingLine", 1))
    return seen


def build():
    if os.environ.get("ACTION") in ("clean", "indexbuild"):
        return 0
    seen = compiled_strings()
    if not seen.get("Localizable"):
        print(f"{CATALOG}: error: The compiler listed no strings, so translations can't be checked. Keep SWIFT_EMIT_LOC_STRINGS on.")
        return 1
    new, lines = {}, []
    for table, keys in sorted(seen.items()):
        path = FOLDER / f"{table}.xcstrings"
        known = load(path)["strings"] if path.exists() else {}
        for key, (source, line) in sorted(keys.items()):
            if key not in known and needs_translation(key):
                new.setdefault(table, {})[key] = f"{Path(source).relative_to(APP) if APP in Path(source).parents else source}:{line}"
                lines.append(f"{source}:{line}: LEVEL: “{key}” isn't translated.")
    WORK.mkdir(parents=True, exist_ok=True)
    (WORK / f"new-{os.environ['TARGET_NAME']}.json").write_text(json.dumps(new, indent=1, ensure_ascii=False), encoding="utf-8")
    lines += [f"{path}:1: LEVEL: {problem}" for path, problem in check_catalogs()]
    if not lines:
        return 0
    # Only for work in progress. A build that ships always has every language.
    waived = os.environ.get("WDNS_UNTRANSLATED") == "allow" and os.environ["CONFIGURATION"] == "Debug"
    for line in lines:
        print(line.replace("LEVEL", "warning" if waived else "error", 1))
    print(f"note: Run app/scripts/localize.py todo, and see {GUIDE}")
    return 0 if waived else 1


def todo():
    work = {}
    for path in (CATALOG, FOLDER / "InfoPlist.xcstrings"):
        for key, entry in load(path)["strings"].items():
            if path != CATALOG and not key.endswith("UsageDescription"):
                continue
            missing = [l for l in LANGUAGES if not texts(entry, l)]
            if missing and entry.get("shouldTranslate") is not False and needs_translation(english(key, entry)):
                work[key] = {"english": english(key, entry), "languages": missing}
    strings = load(CATALOG)["strings"]
    for path in WORK.glob("new-*.json"):
        for key, where in load(path).get("Localizable", {}).items():
            if key not in strings:
                work[key] = {"english": key, "languages": LANGUAGES, "where": where}
    WORK.mkdir(parents=True, exist_ok=True)
    (WORK / "todo.json").write_text(json.dumps(work, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(work)} strings to translate, in {WORK / 'todo.json'}. New ones show up after both apps are built.\nHow: {GUIDE}")
    return 0


def add(files):
    catalog, plist = load(CATALOG), load(FOLDER / "InfoPlist.xcstrings")
    strings, bad, count = catalog["strings"], [], 0
    new = {}
    for path in WORK.glob("new-*.json"):
        new.update(load(path).get("Localizable", {}))
    for file in files:
        for language, translations in load(Path(file)).items():
            if language not in LANGUAGES:
                bad.append(f"{language} isn't one of {' '.join(LANGUAGES)}")
                continue
            quoted = quoted_names(strings, language, translations)
            for key, text in translations.items():
                home = strings if key in strings or key in new else plist["strings"] if key in plist["strings"] else None
                if home is None:
                    bad.append(f"{language}, “{key}” isn't a string in the app. Build first, and copy the key exactly")
                    continue
                entry = home.setdefault(key, {})
                bad += [f"{language}, “{key}” {p}" for p in problems_in(key, english(key, entry), text, quoted)]
                entry.setdefault("localizations", {})[language] = {"stringUnit": {"state": "translated", "value": text}}
                entry["localizations"] = dict(sorted(entry["localizations"].items()))
                count += 1
    if bad:
        print("\n".join(bad) + "\nNothing was added.")
        return 1
    save(CATALOG, catalog)
    save(FOLDER / "InfoPlist.xcstrings", plist)
    print(f"Added {count}.")
    return 0


def prune():
    catalog = load(CATALOG)
    gone = unused(catalog["strings"])
    for key in gone:
        del catalog["strings"][key]
        print(f"removed “{key}”")
    if gone:
        save(CATALOG, catalog)
    return 0


def check():
    found = check_catalogs()
    for path, problem in found:
        print(f"{path.relative_to(APP.parent)}: {problem}")
    print(f"{len(found)} problems. {GUIDE} says how to fix them." if found else f"Every string is translated into all {len(LANGUAGES)} languages.")
    return bool(found)


if __name__ == "__main__":
    command, rest = (sys.argv[1:2] or [""])[0], sys.argv[2:]
    run = {"check": check, "todo": todo, "prune": prune, "build": build, "add": lambda: add(rest)}.get(command)
    if not run or (command == "add") != bool(rest):
        sys.exit(__doc__)
    sys.exit(run())
