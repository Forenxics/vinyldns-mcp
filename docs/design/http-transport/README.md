# HTTP transport design (task 22)

The design for the streamable HTTP transport planned for v0.4.0, with the full record of the adversarial
review that produced it.

**Start with [`design-final.md`](design-final.md).** It is the approved design. The other files are the
review record, kept so each decision can be traced to the argument behind it.

| File | Round | What it is |
|---|---|---|
| [`design-final.md`](design-final.md) | Final | The approved design: decisions, full design, owner decisions, implementation plan |
| [`threat-model.md`](threat-model.md) | 1 | Red team: threat model and acceptance criteria, written without seeing either design |
| [`design-a.md`](design-a.md) | 1 | Architect A: each client sends its own VinylDNS keys |
| [`design-b.md`](design-b.md) | 1 | Architect B: OAuth 2.1 under the MCP authorization spec, with a server-side key vault |
| [`attack.md`](attack.md) | 2 | Red team: attack on both designs; verdict for A with 8 required changes |
| [`design-a-v2.md`](design-a-v2.md) | 3 | Architect A's rebuttal and revised design |
| [`rebuttal-b.md`](rebuttal-b.md) | 3 | Architect B's rebuttal: concedes, and lists what A must leave room for |
| [`final-ruling.md`](final-ruling.md) | 4 | Red team's final ruling on A v2: 5 MUSTs plus SHOULDs, all folded into the final design |

The review ran while task 22 was planned for v0.3.0. Where the round files say "v0.3.0" for keys mode and "v0.4.0"
for OAuth, read v0.4.0 and "a later release". `design-final.md` uses the current numbers.

Code references (`file:line`) point at `main` at commit `ffc78b6`, rmcp 3.16.0, reqwest 0.13.5 and VinylDNS 0.20.2.
They will drift as the code changes.
