# Bonus ideas

Allowed: the SOC dashboard plus **at most one** extra feature.

- **SOC dashboard** (adopted, see [SOC.md](../techspec/SOC.md)): live feed of decisions, signals and explanations; per-agent trust score over time; audit chain status (verified / broken at line N); policy version currently loaded.
- **Extra feature: Adaptive Trust** (adopted; design in [DECISIONS §5](../techspec/DECISIONS.md), dashboard in [SOC.md](../techspec/SOC.md)). Options considered:
  - **Adaptive Trust:** the trust score already exists in our design, so this is the cheapest strong option.
  - **Multi-Agent Trust:** track delegation between agents and catch one agent acting through another (confused deputy).
  - **Autonomous Response:** quarantine an agent, revoke its token, or tighten its policy automatically after repeated signals.
  - **Security Assistant:** ask questions about the audit log in plain English, using the local model.
  - **Kernel-Level Enforcement:** eBPF (Falco/Tetragon). Hard inside a no-privilege container; probably skip.
