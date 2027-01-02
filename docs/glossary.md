# Words explained

Short meanings for the words you meet in indra.

## The basics

| Word | What it means |
|---|---|
| **Agent** | An AI helper that can read files, run commands and write code. Claude Code, Codex and Gemini CLI are agents |
| **Skill** | A set of instructions that teaches an agent one job. `sh-fix` teaches it to fix problems |
| **Plugin** | A bundle of skills you add to an agent |
| **Console** | The indra page in your browser. You open it with `indra serve --open` |
| **Terminal** | The window where you type commands |
| **Target** | The folder an agent works in |
| **Run** | One job from start to end, with everything it wrote |
| **Prompt** | The words you give an agent |
| **Model** | The AI brain an agent uses, such as Opus, Sonnet or Haiku. Bigger ones cost more |
| **Token** | Two meanings. For a model: a small piece of text, which is how use is counted. For the console: the secret key in its web address |

## Security words

| Word | What it means |
|---|---|
| **Vulnerability** | A weak spot an attacker could use |
| **Finding** | A possible problem that indra wrote down |
| **Verified** | Double-checked and believed to be real |
| **False positive** | A false alarm |
| **Severity** | How bad it is: critical, high, medium, low or info |
| **CVSS** | A score from 0 to 10 for how bad a problem is |
| **CVE** | The public number of a known problem, such as `CVE-2026-32597` |
| **PoC** (proof of concept) | The steps that show a problem is real |
| **Attack surface** | Every place an attacker could try to get in |
| **Threat model** | A list of what could go wrong and what protects you |
| **SARIF** | A file format that scanners use for their results |
| **SBOM** | The list of every package your code uses |
| **SQLi, XSS, SSRF, IDOR** | Names for kinds of vulnerability. [How it works](how-it-works.md#whats-inside) lists the 19 kinds indra looks for |

## Words for defenders

| Word | What it means |
|---|---|
| **SOC** | The team that watches for attacks |
| **SIEM** | The system that collects logs, such as Wazuh, Elastic or Splunk |
| **Data source** | A SIEM or a log file that indra may read |
| **Alert** | A message that says something odd happened |
| **Triage** | Deciding what is real and what comes first |
| **Detection rule** | A pattern that raises an alert. **Sigma** is a common format for writing one |
| **Indicator** (IOC) | A clue an attacker leaves, such as an address or a file hash |
| **ATT&CK** | A public list of attacker tricks. Each has a number, such as `T1110` |
| **Blue team, red team, purple team** | Defenders, attackers who have permission, and both working together |

## indra words

| Word | What it means |
|---|---|
| **Autopilot** | One skill that picks the other skills for you and runs them in order |
| **Dry run** | A practice run. It shows what would happen |
| **Gate** | A place where Autopilot stops and asks you first |
| **Workflow** | Steps that run in order |
| **Trigger** | What starts a workflow by itself, such as a time or a new file |
| **Profile** | Saved settings for an agent: its model, its permissions and its tools |
| **Permission mode** | How much an agent may do before it asks you |
| **Stage** | Where a finding is on its way from new to closed |
| **Ticket** | A task in your team's tracker (Jira, GitHub, ClickUp, Linear) that says what to fix |
| **Connector** | The link from indra to a ticket tracker |
| **Pivot** | Give an agent a new direction and keep what it learned |
| **Machine** or **node** | A computer that agents run on |
| **Hub** | The computer that runs the console for the other machines |
| **Engagement** | A test of a live system, with written permission, a list of what may be tested, and an end date |
| **Memory vault** | A folder of notes that agents can look things up in |
| **Learning** | Something an agent suggests remembering. You decide whether to keep it |
| **Harness** or **setup** | A set of agents, skills and prompts for one kind of work |
| **Database** | The one file, `indra.db`, where indra keeps findings, boards, runs and sessions. See [Where indra keeps its data](guides/database.md) |
| **MCP server** | A small program that gives an agent extra tools. See [indra and MCP](guides/mcp.md) |
