"""Headless smoke test of the settings window: it only talks to `suspcheck api`, so this drives the real engine."""
import importlib.machinery, importlib.util, json, os, pathlib, subprocess, sys, tempfile, unittest

sys.dont_write_bytecode = True
ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = pathlib.Path(tempfile.mkdtemp())
ENVIRONMENT = dict(QT_QPA_PLATFORM="offscreen", SUSPCHECK_BIN=str(ROOT / "suspcheck"), SUSPCHECK_SHARE=str(ROOT / "data"),
                   SUSPCHECK_ETC=str(TMP / "etc"), SUSPCHECK_SYSTEM=str(TMP / "sys"), SUSPCHECK_USER=str(TMP / "user"),
                   XDG_CONFIG_HOME=str(TMP / "cfg"), SUSPCHECK_NOUPDATE="1", SUSPCHECK_AUR="http://127.0.0.1:1")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
try:
    from PyQt6.QtWidgets import QApplication
    loader = importlib.machinery.SourceFileLoader("gui", str(ROOT / "suspcheck-gui"))
    gui = importlib.util.module_from_spec(importlib.util.spec_from_loader("gui", loader))
    loader.exec_module(gui)
    HAVE = True
except ImportError:
    HAVE = False


@unittest.skipUnless(HAVE, "PyQt6 is not installed")
class Window(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved = dict(os.environ)
        os.environ.update(ENVIRONMENT)
        cls.app = QApplication.instance() or QApplication([])
        (TMP / "sys" / "feeds").mkdir(parents=True)
        (TMP / "sys" / "feeds" / "sanctions-eu").write_text("bad-bank.example\n")

    @classmethod
    def tearDownClass(cls):
        os.environ.clear()
        os.environ.update(cls.saved)

    def test_everything_goes_through_the_cli_files(self):
        w = gui.Window()
        self.assertNotIn("error", w.state)
        overview, sources, lists, country = (w.pages[i][1] for i in range(4))
        overview.on.setChecked(False)                       # the On/Off switch
        self.assertEqual(json.loads(subprocess.run([sys.executable, str(ROOT / "suspcheck"), "api", "state"], capture_output=True, text=True, env=os.environ).stdout)["enabled"], "no")
        overview.on.setChecked(True)
        overview.cap.setCurrentText("ask")
        self.assertEqual(gui.api("state")["cap"], "ask")
        overview.cap.setCurrentText("block")
        row = next(r for r in range(sources.table.rowCount()) if "OFAC" in sources.table.item(r, 1).text())
        sources.table.cellWidget(row, 2).setCurrentText("warn")      # per-list permission
        self.assertEqual({s["id"]: s["mode"] for s in gui.api("state")["sources"]}["sanctions-ofac"], "warn")
        lists.kind.setCurrentIndex(lists.kind.findData("domains"))
        lists.value.setText("example.org")
        lists.level.setCurrentText("block")
        lists.add()
        self.assertEqual(lists.table.item(lists.table.rowCount() - 1, 0).text(), "example.org")
        lists.table.selectRow(lists.table.rowCount() - 1)
        lists.remove()
        self.assertNotIn("example.org", [e["value"] for e in gui.api("list", "show", "domains")["entries"]])
        shown = [country.table.item(r, 0).text() for r in range(country.table.rowCount())]
        self.assertIn(".ru", shown)
        self.assertNotIn(".il", shown)
        for page in (w.pages[5][1], w.pages[6][1]):
            page.load(w.feeds) if page is w.pages[5][1] else page.load()
        db = w.pages[5][1]
        db.feed.setCurrentIndex(db.feed.findData("sanctions-eu"))
        db.query.setText("bad-bank")
        db.search()
        self.assertEqual(db.results.count(), 1)
        folder = TMP / "pkg"
        folder.mkdir()
        (folder / "PKGBUILD").write_text("pkgname=x\npkgver=1\n# Maintainer: A <a@example.ru>\n")
        gui.api("scan", folder)
        scans = w.pages[6][1]
        scans.load()
        scans.table.selectRow(0)
        self.assertIn("ends in .ru", scans.detail.toPlainText())
        w.grab().save(str(TMP / "window.png"))


if __name__ == "__main__":
    unittest.main()
