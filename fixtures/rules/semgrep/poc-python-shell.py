# Self-test della regola semgrep "poc-python-shell": deve sempre scattare.
# Usato da scripts/doctor.py, non dal demo.
import subprocess


def log(ref):
    return subprocess.run("git log --oneline " + ref, shell=True, capture_output=True)
