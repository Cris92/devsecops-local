# Self-test della regola semgrep "poc-python-eval": deve sempre scattare.
# Usato da scripts/doctor.py, non dal demo.
def calculate(expression):
    return eval(expression)
