#!/usr/bin/env python3
"""Run it: python3 app/scripts/test_localize.py"""
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
import localize


class Texts(unittest.TestCase):
    def ok(self, source, text, quoted=None):
        self.assertEqual(localize.problems_in("k", source, text, quoted or {}), [])

    def bad(self, source, text, quoted=None):
        self.assertNotEqual(localize.problems_in("k", source, text, quoted or {}), [])

    def test_placeholders(self):
        self.ok("%@ has %lld rules", "Regeln in %1$@: %2$lld")
        self.ok("%@ has %lld rules", "%2$lld Regeln in %1$@")
        self.bad("%@ has %lld rules", "%lld Regeln in %@")
        self.bad("%@ is off", "Aus")
        self.ok("Save %lld%%", "%lld%% sparen")
        self.bad("Pause for ${minutes}", "Pause")

    def test_names_and_marks(self):
        self.bad("Open wDNS", "Öffnen")
        self.bad("Tap **Allow**", "Tippe auf Erlauben")
        self.bad("^[%lld app](inflect: true)", "^[%lld App](inflect: true)")
        self.bad("One", " ")

    def test_a_setting_keeps_its_name(self):
        name = {"Work with VPNs": "Mit VPNs nutzen"}
        self.ok("Off while Work with VPNs is on.", "Aus, solange „Mit VPNs nutzen“ aktiv ist.", name)
        self.bad("Off while Work with VPNs is on.", "Aus, solange VPNs erlaubt sind.", name)

    def test_no_words_no_translation(self):
        self.assertFalse(localize.needs_translation("%@ · %1$@"))
        self.assertTrue(localize.needs_translation("%@ a month"))


class App(unittest.TestCase):
    """A small app in a temporary folder."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.app = Path(folder.name)
        self.source = self.app / "View.swift"
        self.source.write_text('Text("Hello \\(name)")\nIconRow("eye", "Brand new")\n')
        strings = {"Hello %@": {"localizations": {l: {"stringUnit": {"state": "translated", "value": "%@!"}} for l in localize.LANGUAGES}}}
        (self.app / "Localization").mkdir()
        catalog = self.app / "Localization" / "Localizable.xcstrings"
        catalog.write_text(json.dumps({"sourceLanguage": "en", "strings": strings, "version": "1.0"}))
        (self.app / "Localization" / "InfoPlist.xcstrings").write_text('{"strings": {}}')
        self.env = {"PROJECT_TEMP_DIR": str(self.app / "tmp"), "CONFIGURATION": "Debug", "ARCHS": "arm64", "TARGET_NAME": "wDNS"}
        for patcher in (patch.multiple(localize, APP=self.app, FOLDER=catalog.parent, CATALOG=catalog, WORK=self.app / "build" / "localize"),
                        patch.dict(os.environ, self.env)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def compile(self, *keys):
        out = self.app / "tmp" / "Debug" / "wDNS.build" / "Objects-normal" / "arm64"
        out.mkdir(parents=True, exist_ok=True)
        items = [{"key": k, "location": {"startingLine": 2}} for k in keys]
        (out / "View.stringsdata").write_text(json.dumps({"source": str(self.source), "tables": {"Localizable": items}}))

    def run_quietly(self, command, *arguments):
        self.output = StringIO()
        with redirect_stdout(self.output):
            return command(*arguments)

    def test_a_new_string_fails_the_build_until_every_language_has_it(self):
        self.compile("Hello %@", "Brand new")
        self.assertEqual(self.run_quietly(localize.build), 1)
        self.assertIn("View.swift:2: error: “Brand new”", self.output.getvalue())
        some = self.app / "some.json"
        some.write_text(json.dumps({l: {"Brand new": "x"} for l in localize.LANGUAGES[1:]}))
        self.assertEqual(self.run_quietly(localize.add, [str(some)]), 0)
        self.assertEqual(self.run_quietly(localize.build), 1, "one language is missing")
        some.write_text(json.dumps({localize.LANGUAGES[0]: {"Brand new": "x"}}))
        self.run_quietly(localize.add, [str(some)])
        self.assertEqual(self.run_quietly(localize.build), 0)

    def test_only_a_debug_build_can_wait(self):
        self.compile("Brand new")
        with patch.dict(os.environ, WDNS_UNTRANSLATED="allow"):
            self.assertEqual(self.run_quietly(localize.build), 0)
            self.assertIn("warning:", self.output.getvalue())
        with patch.dict(os.environ, WDNS_UNTRANSLATED="allow", CONFIGURATION="AppStore"):
            (self.app / "tmp" / "Debug").rename(self.app / "tmp" / "AppStore")
            self.assertEqual(self.run_quietly(localize.build), 1)

    def test_no_strings_from_the_compiler_is_a_failure(self):
        self.assertEqual(self.run_quietly(localize.build), 1)

    def test_a_removed_string_is_found_and_pruned(self):
        self.source.write_text("")
        self.assertEqual(localize.unused(localize.load(localize.CATALOG)["strings"]), ["Hello %@"])
        self.run_quietly(localize.prune)
        self.assertEqual(self.run_quietly(localize.check), 0)

    def test_a_bad_translation_adds_nothing(self):
        before = localize.CATALOG.read_text()
        file = self.app / "bad.json"
        file.write_text(json.dumps({"de": {"Hello %@": "Hallo"}}))
        self.assertEqual(self.run_quietly(localize.add, [str(file)]), 1)
        self.assertEqual(localize.CATALOG.read_text(), before)


if __name__ == "__main__":
    unittest.main()
