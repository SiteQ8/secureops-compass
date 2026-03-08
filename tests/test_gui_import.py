from pathlib import Path


def test_streamlit_app_exists():
    assert Path('streamlit_app.py').exists()
