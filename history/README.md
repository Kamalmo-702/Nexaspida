# history/ — finished one-time patch scripts

These scripts were used once, in order, to modify `agent.py` during development
(`patch_agent.py`, then `patch2.py` … `patch13.py`). Their changes are already
part of the current `agent.py`.

**They are finished. Do not run them again.** Running one a second time would
either fail on its own assertions or corrupt `agent.py`.

There is no `patch7.py`: patch 7 was never applied and is not part of the code.

They are kept only as a record of how the guardrails were added step by step.
