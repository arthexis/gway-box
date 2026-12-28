"""Legacy provider import path for policy validation only."""
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "policy", Path(__file__).with_name("recovery-policy.py"))
policy_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy_module)
