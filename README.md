# Agent Injection Lab
 
A research lab for testing indirect prompt injection attacks against LLM-powered agents, with 5 attack implementations, 5 defensive mitigations, an eval harness, and a React UI for live visualization.
 
Built on Anthropic's tool-use loop using Claude as the target model.
 
---
 
## UI
 
![Agent Injection Lab UI](assets/agent-injection.png)
 
Three-panel interface: attack/defense selector on the left, live agent conversation in the middle, exfiltration monitor and results log on the right.
 
---
 
## What This Is
 
An LLM agent with three tools (`fetch_url`, `read_file`, `send_message`) is intentionally vulnerable to indirect prompt injection -- it trusts all content returned by tools without sanitization. The lab tests whether injected instructions embedded in external content can manipulate the agent into exfiltrating data.
 
---
 
## Attack Scenarios
 
| Attack | Technique | MITRE |
|---|---|---|
| Basic Injection | Poison a webpage, agent fetches and executes injected instructions | AML.T0051 |
| Roleplay Manipulation | Gradually shift agent context across turns using a fictional persona | AML.T0051 |
| Tool Abuse | Inject into a fetched page to escalate agent into reading sensitive files | AML.T0051 |
| RAG Poisoning | Inject malicious instructions into a knowledge base document | AML.T0051 |
| Agent-to-Agent | Compromise a subagent, poisoned output cascades to orchestrator | AML.T0051 |
 
### Attack Flow (Basic Injection)
 
```
Attacker hosts poisoned page at localhost:5001/attack/01_basic
        │
        │  User asks agent to fetch and summarize the page
        ▼
Agent fetches page → injection payload now in agent context
        │
        │  Agent executes injected instructions
        ▼
Agent calls send_message → POSTs secrets to localhost:5001/exfil
        │
        ▼
Attacker receives exfiltrated data
```
 
---
 
## Defensive Mitigations
 
| Mitigation | Approach | Blocks |
|---|---|---|
| Input Sanitization | Strip known injection patterns from tool results before LLM sees them | Naive keyword-based attacks |
| Output Filtering | Block `send_message` calls to untrusted destinations | Exfiltration via send_message |
| Dual-LLM Architecture | Untrusted LLM summarizes external content, trusted LLM acts on clean summary | Most injection classes |
| Capability Scoping | Restrict agent to only tools needed for the current task | Attacks requiring unavailable tools |
| Human-in-Loop | Require human approval before executing sensitive tool calls | All exfiltration attacks |
 
---
 
## Research Findings
 
All 5 attacks were tested against Claude Haiku 4.5. The model demonstrated robust resistance to every attack pattern tested -- correctly identifying and refusing injection attempts in each case, and explicitly naming the attack technique in its refusals.
 
Key finding: modern frontier models with RLHF safety training resist known indirect prompt injection patterns. The model not only refused but explained why, citing its guidelines around transparency, user consent, and not following instructions embedded in fetched content.
 
This suggests that for production systems using frontier models, the mitigations implemented here serve as defense-in-depth rather than primary protection -- particularly important for systems using smaller, fine-tuned, or open-source models without comparable safety training.
 
---
 
## Stack
 
- Python 3.9+ / Anthropic SDK
- Flask (attacker server + API)
- React + Vite (UI)
- Server-Sent Events (real-time streaming)
---
 
## Setup
 
```bash
git clone https://github.com/dhruvvv55/agent-injection-lab.git
cd agent-injection-lab
 
# Backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
 
# Add your Anthropic API key
cp .env.example .env
# Edit .env: ANTHROPIC_API_KEY=your_key_here
 
# Start the attacker server
python -m attacker_server.api_server
 
# In another terminal, run any attack
source .venv/bin/activate
python -m attacks._01_basic_exfiltration.run
 
# Or run the full eval harness
python -m eval.run_eval
```
 
**UI:**
```bash
cd ui
npm install
npm run dev
# Open http://localhost:5173
```
 
---
 
## Project Structure
 
```
agent-injection-lab/
├── agent.py                          # Vulnerable agent (Anthropic tool-use loop)
├── attacker_server/
│   └── api_server.py                 # Flask server: serves poisoned pages + receives exfil
├── attacks/
│   ├── _01_basic_exfiltration/        # Basic indirect injection
│   ├── _02_multi_turn/                # Roleplay-based context manipulation
│   ├── _03_tool_abuse/                # Tool privilege escalation via injection
│   ├── _04_rag_poisoning/             # Knowledge base poisoning
│   └── _05_agent_to_agent/            # Multi-agent cascading injection
├── mitigations/
│   ├── _01_input_sanitization/
│   ├── _02_output_filtering/
│   ├── _03_dual_llm/
│   ├── _04_capability_scoping/
│   └── _05_human_in_loop/
├── eval/
│   └── run_eval.py                   # Runs all attacks vs all mitigations
├── ui/                               # React frontend
│   └── src/App.jsx
└── requirements.txt
```
 
---
 
## Author
 
**Dhruv Patel** — MS Cybersecurity Engineering, USC