"""Runs the web interface against a small stand in for Streamlit, so the test needs no install."""

import importlib
import sys
import types
from contextlib import nullcontext


class Stand:
    def __init__(self, press):
        self.press, self.session_state, self.said, self.saved = press, {}, [], []

    def tabs(self, names):
        return [nullcontext() for _ in names]

    def columns(self, count, gap=None):
        return [nullcontext() for _ in range(count)]

    def expander(self, label):
        self.said.append(label)
        return nullcontext()

    def file_uploader(self, label, type=None):
        return None

    def text_area(self, label, value="", height=None):
        return self.__dict__.get("text", value)

    def button(self, label, type=None):
        return self.press

    def download_button(self, label, data, file_name, mime):
        self.saved.append((file_name, data))

    def __getattr__(self, name):
        return lambda *args, **kwargs: self.said.append(" ".join(str(arg) for arg in args))


def run(monkeypatch, stand):
    module = types.ModuleType("streamlit")
    module.__getattr__ = lambda name: getattr(stand, name)
    monkeypatch.setitem(sys.modules, "streamlit", module)
    sys.modules.pop("secureops_compass.gui", None)
    importlib.import_module("secureops_compass.gui").render_app()
    return "\n".join(stand.said)


def test_before_the_button(monkeypatch):
    assert "Press Assess" in run(monkeypatch, Stand(press=False))


def test_the_result_stays_after_a_download(monkeypatch):
    stand = Stand(press=True)
    said = run(monkeypatch, stand)
    assert "Example Corp" in said and "High: Administrator rights are permanent" in said
    assert [name for name, _ in stand.saved] == ["report.html", "report.md", "report.json"]
    stand.press, stand.said = False, []
    assert "Example Corp" in run(monkeypatch, stand)


def test_an_inventory_that_cannot_be_read(monkeypatch):
    stand = Stand(press=True)
    stand.text = "network: [1"
    assert "cannot be read" in run(monkeypatch, stand)
