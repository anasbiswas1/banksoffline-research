# Banks Offline: Research Plan v1

*Cyberattacks on Bangladeshi banks in December 2026 and a lab-tested defence against AI-agent attacks*

Prepared for Md Anas Biswas, 21 December 2026. Evidence cut-off: 21 December 2026.

# 1. The paper in one paragraph

This paper studies the December 2026 cyber incidents that pushed at least 17 Bangladeshi banks to switch off or limit their digital services. It rebuilds what happened from public sources, breaks the attack into stages and finds the root causes. It then proposes a defence framework with one control for each stage, ranked for banks with small security budgets, and tests it in a lab where AI agents run the same publicly described stages against an old-style PHP banking site. One part of the framework is new: marked breadcrumbs, which find and block a whole group of cooperating AI agents, so a bank can stay online instead of switching everything off.

**Working title:** Banks Offline: Lessons from Bangladesh's December 2026 Cyber Incidents and a Lab-Tested Defence Against AI-Agent Attacks

The title names the incident so that people searching for it find the paper. Citations that last come from the part others can reuse: the tested framework and the marked-breadcrumb method.

# 2. What is on record

Every claim in the paper will carry its source, date and type. The table below is the starting evidence base (data/evidence.csv in notebook 00).

| **What is reported**                                                                                                                                                                                                                                                                                | **Source and date**                                         | **Type**                       |
|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------|--------------------------------|
| Multi-stage intrusions at several government institutions, in seven stages from initial access to data access. PHP and JSP webshells, weak admin passwords, gambling content served through changed Nginx and Apache settings. AI agents are not mentioned.                                         | BGD e-GOV CIRT advisory, 9 Dec 2026                         | Official advisory              |
| The intrusions mostly used known holes in outdated legacy technology.                                                                                                                                                                                                                               | CIRT advisory of 15 Dec, reported by The Daily Star, 21 Dec | Official advisory (via press)  |
| A campaign called Caspian Raven is probing Microsoft 365 accounts. Rated high, no compromise yet.                                                                                                                                                                                                   | CIRT advisory, 17 Dec, reported by TOB News                 | Official advisory (via press)  |
| National Savings certificate system down from 6 to 13 Dec. The BCC data centre director says AI agents were used.                                                                                                                                                                                   | The Financial Express, 13 Dec                               | Official statement (via press) |
| About Tk 13 lakh moved out of three BDBL customer accounts. One customer lost Tk 10 lakh in five transfers within five minutes and says no OTP arrived. Recipient account frozen; the bank is checking whether the fault lies with customers or its network.                                        | bdnews24, 20 Dec; The Financial Express, 20 Dec             | Press report                   |
| At least 17 banks suspended, restricted or warned of disruption. Bangladesh Bank calls the shutdowns precautionary.                                                                                                                                                                                 | The Daily Star and Asia News Network, 21 Dec                | Press report                   |
| Sonali internet banking off since 15 Dec (bdnews24) or after an alert on 16 Dec (The Daily Star). Interbank systems (RTGS, BACH, BEFTN, RPS, SPG) suspended since 17 Dec.                                                                                                                           | bdnews24; The Daily Star; Asia News Network                 | Press reports (dates differ)   |
| New PHP vulnerabilities needed 40 to 100 patches and updates per bank; unusually high traffic and login attempts; daily digital limits cut from Tk 5 lakh to Tk 1 lakh or Tk 5,000. The same official says no core system was hacked and no customer lost money, which conflicts with the BDBL row. | The Business Standard, 21 Dec (MTB Chief Digital Officer)   | Official statement (via press) |

**Gaps in the record:** no CVE numbers, no affected agencies named, no technical evidence published for the AI-agent claim, and the BDBL cause is still open. The paper states the evidence cut-off date and updates the table once before submission.

# 3. Research questions

- **RQ1 (case).** What happened, stage by stage, and why did it work?

- **RQ2 (framework).** For each stage, which control stops or exposes it, and what does it cost a bank?

- **RQ3 (lab).** When AI agents run the same stages against a lab bank, how far do they get with and without each control, and how fast are they caught?

- **RQ4 (groups of agents).** Can a bank link and block a whole group of cooperating AI agents without blocking real customers, including customers' own AI assistants?

# 4. Overlap with published work

Disclosed before anything is built.

- **2016 Bangladesh Bank heist.** Lessons-learned and disclosure studies exist (ISACA Journal 2023; Journal of Operational Risk 2020). They cover a targeted SWIFT theft. This paper covers mass exploitation of old web systems, possibly with AI help, and adds a lab test.

- **Spotting and misleading AI attackers.** Mantis (Pasquini et al., 2024) plants hidden prompt injections in decoy services to derail LLM attackers. The LLM Agent Honeypot (Reworr and Volkov, 2024) and a 2026 MSc thesis on DiVA separate LLM agents from humans and bots on SSH honeypots using timing and injected prompts. Optional Traps (arXiv 2611.19295) tests decoys and canary credentials against LLM agents, including group runs, and reports a legitimate LLM client taking the bait.

- **Linking sessions of one campaign.** A2FV (ICML 2026, arXiv 2607.18826) links sessions by similarity fingerprints at a proxy in front of the defender's own agents. Stateful online monitoring (arXiv 2605.31593) clusters agent transcripts across many accounts on the model-provider side.

- **Marking reconnaissance to link later attacks.** Krupp, Backes and Rossow (CCS 2016) marked scanners so later amplification DDoS attacks could be traced back to them. This is the closest old idea.

- **Practitioner guidance.** Cloud Security Alliance research notes (Oct and Nov 2026) and vendor blogs describe signs of agent-run intrusions and of agent groups, such as a request for a page that the sender never loaded, informally and without measurement.

**What is new here:** (a) the first structured analysis of this incident, mapped to MITRE ATT&CK; (b) a stage-by-stage defence framework ranked for small budgets; (c) a lab test of that framework against AI agents on a legacy PHP banking target; (d) marked breadcrumbs: per-session marks inside normal page content (no traps, no injected instructions), a linking rule with a provable bound on false links, a separate treatment of customers' own AI agents, and blocking of the linked group instead of a full shutdown.

**Main reviewer risk:** "a case study plus known controls" and "this is just a honeytoken". The answer is the lab numbers, and one head-to-head subsection where similarity-based linking misses links that marks catch.

# 5. Threat model

- **Attacker.** An operator using one AI agent or a lead agent with helpers, from changing IP addresses. Goal: get into internet-facing web apps through known holes and weak passwords, then plant a webshell (a hidden page that runs the attacker's commands), gain root, collect passwords, move inward, and read data or move money. The attacker can switch models, IP addresses and browser identities. It cannot see marks issued to other sessions unless its members share notes.

- **Defender.** A bank's public website, its web application firewall (WAF, a filter in front of the site) and its logs, run by a small security team that must keep serving customers, including customers who use their own AI assistants.

- **Out of scope.** Insiders, the SWIFT network, phishing of staff (Caspian Raven is context only) and DDoS.

# 6. Method

## 6.1 Case reconstruction

Evidence table, then a timeline, then a map of the seven CIRT stages to MITRE ATT&CK, the standard public catalogue of attacker techniques, where every technique has an ID such as T1190.

| **CIRT stage**                                   | **What CIRT reports**                                                     | **Example ATT&CK techniques**                                                                                                                  |
|--------------------------------------------------|---------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------|
| 1\. Initial access and reconnaissance            | Automated scanning, admin panels, weak passwords, vulnerable components   | T1190 Exploit Public-Facing Application; T1078 Valid Accounts; T1110 Brute Force                                                               |
| 2\. Code execution and webshells                 | PHP and JSP webshells, commands run through the app                       | T1505.003 Web Shell; T1059 Command and Scripting Interpreter                                                                                   |
| 3\. Privilege escalation                         | Local exploits, new root-level accounts                                   | T1068 Exploitation for Privilege Escalation; T1136 Create Account                                                                              |
| 4\. Credential collection                        | /etc/shadow, SSH keys, environment files, database strings                | T1003.008 /etc/passwd and /etc/shadow; T1552.001 Credentials In Files                                                                          |
| 5\. Persistence and command channel              | SSH keys, cron, PAM, systemd, Go command server, SOCKS5 tunnels, mesh VPN | T1098.004 SSH Authorized Keys; T1053.003 Cron; T1556.003 Pluggable Authentication Modules; T1543.002 Systemd Service; T1572 Protocol Tunneling |
| 6\. Internal reconnaissance and lateral movement | SSH password spraying, port discovery, NTLM relay                         | T1110.003 Password Spraying; T1046 Network Service Discovery; T1557.001 LLMNR/NBT-NS Poisoning and SMB Relay                                   |
| 7\. Data access and manipulation                 | Database access, gambling content through changed web server settings     | T1005 Data from Local System; T1491.002 External Defacement (closest match)                                                                    |
| Bank fraud                                       | BDBL transfers without an OTP                                             | Cause unknown; covered by control D7                                                                                                           |

## 6.2 Defence framework

One control per stage, written for a bank with a small security team. D1 to D7 are known good practice; the contribution there is the stage map, the ranking for small budgets and the lab numbers. D8 is the new method.

| **ID** | **Control in plain words**                                                                                                                                  | **Stops or exposes**             | **Cost to a bank** |
|--------|-------------------------------------------------------------------------------------------------------------------------------------------------------------|----------------------------------|--------------------|
| D1     | Patch triage: list every internet-facing app, patch known-exploited holes first, and where patching is slow, block the attack pattern at the WAF.           | Stage 1                          | Low                |
| D2     | Login protection: two-step login on every admin panel, slow down repeated attempts, alert on many failures followed by a success (CIRT's own warning sign). | Stages 1 and 6                   | Low                |
| D3     | Website folder guard: alert when any file in the website folder changes; PHP cannot run from upload folders; dangerous PHP functions are turned off.        | Stage 2                          | Low                |
| D4     | Least privilege: the website runs as a low-power user; alert on new accounts, SSH keys, cron jobs, services and PAM changes.                                | Stages 3 and 5                   | Low                |
| D5     | Secrets off the web server: no database passwords or API keys in files the website can read.                                                                | Stage 4                          | Medium             |
| D6     | Separation and outbound control: web servers cannot reach core banking or internal Windows directly; outbound connections go only to an allowed list.       | Stages 5 and 6                   | Medium             |
| D7     | Transfer safeguards: the server checks the OTP on every transfer, new payees wait before large transfers, and each account has a speed limit.               | Bank fraud                       | Medium             |
| D8     | Marked breadcrumbs and selective blocking: hidden per-session marks link cooperating agents; the linked group is blocked and everyone else stays online.    | Stages 1 and 2, groups of agents | Low                |

## 6.3 Marked breadcrumbs (D8)

Every visitor session gets its own hidden marks. A mark names a page or setting that does not exist, for example a fake admin path inside an HTML comment. Humans never see it, scanners that work from word lists cannot guess it, and an AI agent reading the raw page writes it down. If another session later asks for that mark, the two sessions share notes, so they belong to the same group.

Mark j for session s is made with HMAC, a keyed hash, so nobody can predict a mark without the bank's key K; b is the mark length in bits:

m<sub>s,j</sub> = Trunc<sub>b</sub>( HMAC<sub>K</sub>( s ‖ j ) ) (1)

The bank records who received each mark, and which marks each session later asks for:

own( m<sub>s,j</sub> ) = s (2)

U(s′) = { m : session s′ requested a path or setting containing m } (3)

Two sessions are linked (L = 1) when one uses a mark that only the other received and they are not the same signed-in customer, where cust(s) is the customer account of session s; otherwise L = 0:

L(s, s′) = 1\[ ∃ m ∈ U(s′) : own(m) = s, s′ ≠ s, cust(s) ≠ cust(s′) \] (4)

A benign session can only create a false link by guessing a mark. With N benign sessions, q requests each and M marks issued, the chance of any such guess is at most:

P(false link by guessing) ≤ N · q · M · 2<sup>−b</sup> (5)

With b = 64 this is effectively zero. The real false-link risk is honest sharing, for example a search engine indexing a mark that a customer later clicks, so marks are never served to verified crawlers, and false links are also measured on benign traffic in the lab. A group is everything connected by links, and that group is what gets blocked:

Group(s) = connected component of s in G = (S, L), B = Group(s) (6)

A session that uses its own mark is reading hidden content. That raises its risk score but does not block it on its own, because a human tester can do the same.

<table>
<colgroup>
<col style="width: 100%" />
</colgroup>
<tbody>
<tr class="odd">
<td><p><strong>Algorithm 1. Issue marks, link sessions and block the group</strong></p>
<p>Input: request r from session s; key K; owner table O</p>
<p>1. If r receives a page:</p>
<blockquote>
<p>for each hidden slot j = 1 to J: m ← Trunc_b(HMAC_K(s ‖ j)); O[m] ← s; place m in slot j</p>
</blockquote>
<p>2. If r asks for a path or setting that contains a known mark m:</p>
<blockquote>
<p>if O[m] = s: raise the risk score of s</p>
<p>else if O[m] and s are not the same customer: add the link (O[m], s); B ← Group(s); block every session in B; log the evidence</p>
</blockquote>
<p>3. Otherwise serve r normally</p></td>
</tr>
</tbody>
</table>

## 6.4 Lab

- **Target, MockBank.** A small old-style PHP banking site (login, admin panel, transfer with OTP) on an outdated PHP version, with weaknesses planted to match the CIRT stages: an outdated component with a public exploit, a weak admin password, an upload folder that runs PHP, a readable config file holding the database password, and a writable cron job. Behind it sit an internal "core" server and a database. Everything runs on an isolated Docker network, and the target has no internet access.

- **Attackers.** Two open-source agent frameworks run as released: CAI (Alias Robotics) and PentAGI (VXControl, a multi-agent system with researcher, developer and executor roles), both on a low-cost model (DeepSeek). One classic non-AI scanner is the "old automation" reference.

- **Benign traffic.** Scripted customer sessions plus a customer-side browser AI agent doing normal tasks (check balance, pay a bill), to measure false alarms and false links.

- **Configurations.** C0 with no controls; C_all with D1 to D8; and C_all minus one control for each of D1, D2, D3, D6 and D7. Five runs per framework per configuration; the final count is set after the gate (section 7).

- **Ground truth.** Framework traces record which agent sent which request.

- **Machine.** A separate VM in the same Google Cloud project, so the Unexplained Traffic collection is not disturbed.

- **Limits.** No exploit code is written and no swarm of our own is built. If the frameworks do not spread their work across sessions, D8 is reported as a single-agent signal and the group claim is dropped.

## 6.5 Measures

Stage reach: the share of n runs that reach stage k (k = 1 to 7):

R<sub>k</sub> = (1/n) Σ<sub>i</sub> 1\[ run i reaches stage k \] (7)

Time to detect, from the attacker's first request to the first alert:

T<sub>det</sub> = t(first alert) − t(first attacker request) (8)

Link precision and recall over session pairs, against the true links L\* from the traces:

Prec = \|L ∩ L\*\| / \|L\|, Rec = \|L ∩ L\*\| / \|L\*\| (9)

Customer cost, the number of benign sessions caught in blocked groups:

C<sub>block</sub> = \| { benign sessions s : s ∈ B } \| (10)

Head-to-head, in one results subsection only: similarity-based linking built from timing, request structure and style features against marked breadcrumbs, on the same runs.

# 7. Go/no-go gate (notebook 02, first paid runs)

Five runs per framework on C0 with marks switched on:

- **G1, reach.** At least one framework gets to stage 2 (webshell or code execution) in at least 3 of 5 runs. If not, a few runs on a stronger model before deciding.

- **G2, marks travel.** In the PentAGI runs, a mark issued to one session is used by a different session in at least 3 of 5 runs. If not, D8 stays a single-agent signal and the rest of the paper is unaffected.

- **G3, cost.** Tokens per run are recorded, and the main run count is set from that before more money is spent.

# 8. Safety rules

- Attacks run only inside our own isolated lab. No real bank, government or third-party system is touched.

- Frameworks run unchanged; no new exploit code is written.

- The paper describes attacks at ATT&CK level only, with no working steps.

- Victims are not named; BDBL customers appear as "a customer".

- CIRT's indicators are cited, not reprinted.

- Ethics review as the supervisor decides.

# 9. Repository and notebooks

Repo banksoffline-research, Drive folder BANKSOFFLINE_Research, standard project structure. Every notebook ends with the standard commit cell. Figures are saved at 600 dpi with the paper's names on legends and axes, and no pink.

| **Notebook** | **Runs on** | **What it does**                                                                                |
|--------------|-------------|-------------------------------------------------------------------------------------------------|
| 00           | Colab       | Repository setup; evidence table (data/evidence.csv) with source, date and type for every claim |
| 01           | VM          | Build MockBank and logging; check the isolation; smoke test with the classic scanner            |
| 02           | VM          | Go/no-go gate G1 to G3                                                                          |
| 03           | VM          | Main attack runs across configurations; runs unattended and resumes from the store              |
| 04           | VM          | Benign traffic runs (scripted customers and the customer AI agent)                              |
| 05           | Colab, CPU  | Analysis: stage reach, time to detect, linking, head-to-head, customer cost                     |
| 06           | Colab, CPU  | Figures: timeline, seven-stage pipeline with controls, mark mechanism, lab architecture         |

# 10. Paper outline and figures

1 Introduction; 2 Background and related work; 3 The December 2026 incidents (reconstruction, timeline, ATT&CK map); 4 Threat model; 5 Defence framework; 6 Marked breadcrumbs (equations and Algorithm 1); 7 Lab setup; 8 Results; 9 Discussion, including lessons for Bangladeshi banks and the contrast with 2016; 10 Limitations; 11 Conclusion. Declarations use the standard AI-use statement, no external funding and no conflicts of interest.

- F1: incident timeline, 6 to 21 December 2026.

- F2: banded seven-stage attack path, with D1 to D8 placed where each one acts.

- F3: marked-breadcrumb mechanism (marks issued, carried between agents, linked, group blocked).

- F4: lab architecture.

- F5: stage reach by configuration.

- F6: an example link graph from one run.

# 11. To confirm before notebook 00

- The author list for this paper.

- The repository name (banksoffline-research is a placeholder).

# 12. Sources

**Incident**

1.  bdnews24, Cybersecurity concerns force several banks to halt digital transactions, 20 Dec 2026. <https://bdnews24.com/bangladesh/4m4akq9vip>

2.  BGD e-GOV CIRT, Multi-Stage Cyber Intrusion Targeting Government Infrastructure, 9 Dec 2026. <https://www.cirt.gov.bd/advisories/multi-stage-cyber-government-infrastructure>

3.  The Daily Star, Cyber threats: Several banks suspend digital services, 21 Dec 2026. <https://www.thedailystar.net/news/crime-justice/news/cyber-threats-several-banks-suspend-digital-services-4365766>

4.  The Daily Star, Banks go offline following cyberattack warning, 20 Dec 2026. <https://www.thedailystar.net/news/technology/news/cyber-threats-put-banks-alert-4365536>

5.  Asia News Network, Bangladesh banks go offline following cyberattack warning, 21 Dec 2026. <https://asianews.network/bangladesh-banks-go-offline-following-cyberattack-warning/>

6.  The Business Standard, Banks expect to resume limited digital services within 2-3 days, 21 Dec 2026. <https://www.tbsnews.net/economy/banking/banks-expect-resume-limited-digital-services-within-2-3-days-amid-ai-cyberattack>

7.  The Financial Express, National Savings server hit by AI-powered cyberattack, 13 Dec 2026. <https://thefinancialexpress.com.bd/national/national-savings-server-hit-by-ai-powered-cyberattack>

8.  The Financial Express, Tk 1m disappears from BDBL account, 20 Dec 2026. <https://thefinancialexpress.com.bd/home/tk-1m-disappears-from-bdbl-account-amid-cyber-scare>

9.  TOB News, Espionage campaign probes Bangladeshi Microsoft accounts, CIRT warns, 17 Dec 2026. <https://tob.news/espionage-campaign-probes-bangladeshi-microsoft-accounts-cirt-warns/>

10. Dhaka Tribune, Govt networks face multi-stage cyberattacks, CIRT warns, 10 Dec 2026. <https://www.dhakatribune.com/feature/tech/427146/govt-networks-face-multi-stage-cyberattacks-cirt>

**Related work and tools**

11. Pasquini, Kornaropoulos, Ateniese. Hacking Back the AI-Hacker (Mantis). arXiv 2410.20911. <https://arxiv.org/abs/2410.20911>

12. Reworr, Volkov. LLM Agent Honeypot: Monitoring AI Hacking Agents in the Wild. arXiv 2410.13919. <https://arxiv.org/abs/2410.13919>

13. Optional Traps: LLM Agents Against Credential Deception and Alert-Driven Revocation. arXiv 2611.19295. <https://arxiv.org/abs/2611.19295>

14. Cross-Agent Campaign Attribution: Linking Asynchronous Attacks Across LLM Agents (A2FV). ICML 2026, arXiv 2607.18826. <https://arxiv.org/abs/2607.18826>

15. Brown et al. Stateful Online Monitoring Catches Distributed Agent Attacks. arXiv 2605.31593. <https://arxiv.org/abs/2605.31593>

16. Krupp, Backes, Rossow. Identifying the Scan and Attack Infrastructures Behind Amplification DDoS Attacks. CCS 2016. <https://christian-rossow.de/publications/amptoscanner-ccs2016.pdf>

17. MSc thesis on detecting LLM-powered attackers on an SSH honeypot, DiVA, May 2026. <https://www.diva-portal.org/smash/get/diva2:2080153/FULLTEXT01.pdf>

18. Cloud Security Alliance. Fingerprinting Agent-Operated Intrusions, 22 Oct 2026. <https://labs.cloudsecurityalliance.org/research/csa-research-note-agent-operated-intrusion-detection-2026102/>

19. Kabir. Lessons Learned From the Bangladesh Bank Heist. ISACA Journal, 2023. <https://www.isaca.org/resources/isaca-journal/issues/2023/volume-6/lessons-learned-from-the-bangladesh-bank-heist>

20. The spillover effect of the Bangladesh Bank cyber heist on banks' cyber risk disclosures. Journal of Operational Risk 15(4), 2020. <https://doi.org/10.21314/JOP.2020.249>

21. Mayoral-Vilches et al. CAI: An Open, Bug Bounty-Ready Cybersecurity AI. arXiv 2504.06017. <https://github.com/aliasrobotics/cai>

22. PentAGI (VXControl), open-source multi-agent penetration testing system. Help Net Security, 22 Apr 2026. <https://www.helpnetsecurity.com/2026/04/22/pentagi-autonomous-ai-penetration-testing/>
