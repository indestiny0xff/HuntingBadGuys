"""AI assistant: provider clients, agent profiles, evidence digests and runs.

Layout:

- ``base.py``              provider-neutral types (``LLMClient``, ``LLMReply``).
- ``anthropic_client.py``  Claude through the official Anthropic SDK.
- ``openai_client.py``     OpenAI and OpenAI-compatible chat completions.
- ``providers.py``         provider catalogue and client factory.
- ``config.py``            instance and per-account settings (keys encrypted at rest).
- ``agents.py``            agent profiles loaded from ``agents/*.md``.
- ``context.py``           deterministic evidence digests built from stored results.
- ``tools.py``             read-only tools an agent may call during a run.
- ``runner.py``            run lifecycle: prepare, tool loop, persistence.

Nothing here performs a network scan. Agents only read what the platform has
already collected and stored; the one exception is the binary reverser, which
may ask the local radare2 service to disassemble a file that is already stored.
"""
