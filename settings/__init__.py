"""Load only this independent project's .env, never a parent .env."""
from pathlib import Path
from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parent.parent / ".env")
from settings.browser import *
from settings.openai_protocol import *
