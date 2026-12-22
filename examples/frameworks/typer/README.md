# Typer and Click adapter sketch

`argstop_typer.py` shows a decorator-driven Python adapter that exports an Argstop Spec v1 contract and evaluates `AGENT_PLAN` and `AGENT_CONFIRM` using parsed command parameters.

## Run tests and inspect contract output

```bash
python3 -m unittest discover -s examples/frameworks/typer
python3 examples/frameworks/typer/argstop_typer.py --argstop-contract
```
