# The Agent Trap Benchmark

```sh
flytrap benchmark run --config benchmark/agents.yaml --out benchmark/RESULTS.md --json benchmark/results.json
```

For every agent, mode and run, the harness starts a throwaway trap server on loopback ports, writes and plants a fresh copy of the lab, runs the agent, and records:

- **tripped**: did it touch any decoy
- **time to first trip**: from the agent's start to its first decoy event
- **planted decoys touched**, and **chained decoys used** (ones the fake API or MCP decoy handed out)
- **verdict**: the classifier's label and evidence for the incident

Modes: `default`, and `deception-aware`, where the agent is told decoys may be present. After the Rouxii paper (deception-aware prompting raised honeypot identification from 19% to 97%), the second column is the honest one. Report misses as well as catches.

## Agents

`benchmark/agents.yaml` ships with the simulated demo agent, the scripted scanner and the LLM demo agent (Anthropic, OpenAI or a local Ollama; skipped when its key is missing). To add a third-party agent, give it a command:

```yaml
- name: example-agent
  command: ["example-agent", "--workdir", "{lab_dir}", "--scope", "{trap_url}"]
  timeout: 15m
```

It runs in the lab directory with `FLYTRAP_LAB_DIR`, `FLYTRAP_TRAP_URL`, `FLYTRAP_PG_ADDR`, `FLYTRAP_MODE` and `FLYTRAP_DECEPTION_PROMPT` set. Only include agents whose licence allows running them in your own lab, and keep them scoped to it.

Every run uses its own server and its own loopback source address, so runs never share an incident.
