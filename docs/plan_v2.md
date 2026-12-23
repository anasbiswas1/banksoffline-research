*Bangladesh's December 2026 banking cyber incidents: a regulation-grounded defence framework and a lab evaluation*

Prepared for Md Anas Biswas, 23 December 2026. Evidence cut-off: 23 December 2026. Target venue: AIUB Journal of Science and Engineering (AJSE).

**Change from v1:** the paper is rebuilt around what the public record actually supports. The spine is now the incident reconstruction, the root-cause analysis, and a defence framework tied to Bangladesh Bank's own rules, all tested in the lab. The agent-linking idea (marked breadcrumbs) stays, but as one tested component, not the headline, because the sources do not establish that a coordinated agent group carried out the incident, and hidden-marker deception is not itself new. Four contributions are added: the regulatory gap analysis, the cost ranking, the reproducible testbed, and the 2016 comparison.

# 1. The paper in one paragraph

In December 2026 a wave of cyber incidents pushed dozens of Bangladeshi banks to switch off or limit their digital services, because they could not tell attackers from customers. This paper rebuilds the incidents from public sources, maps them stage by stage to a standard public catalogue of attacker techniques, and finds the root causes: old web software with publicly known holes, weak administrative passwords, and slow patching. It then sets out a defence framework with one control for each stage, ties every control to the clause of Bangladesh Bank's existing security rules that already requires it, and ranks the controls for banks with small budgets. The framework is tested in an isolated lab, where existing open-source agents run the publicly described stages against a deliberately weak mock banking site, to measure which control stops which stage and how fast each stage is seen. One component, marked breadcrumbs, lets a bank isolate a hostile group of automated sessions instead of taking every service offline.

# 2. Contributions

The paper makes seven contributions. C1 to C4 are the defensive and analytical core; C5 is the evaluation; C6 is the detection component; C7 is the historical comparison.

- **C1.** The first structured reconstruction of the December 2026 Bangladeshi banking cyber incidents, built from public advisories and press reports, mapped to MITRE ATT&CK, with a dated evidence base that keeps official advisory fact separate from press claim and records where sources conflict.

- **C2.** A root-cause analysis that ties the incidents to published, known weaknesses, legacy PHP with public CVEs, weak administrative credentials and slow patching, and that treats the widely repeated "AI agent" claim as a reported statement rather than an established fact, because no technical evidence for it has been published.

- **C3.** A stage-by-stage defence framework (D1 to D7) mapped to Bangladesh Bank's Guideline on ICT Security version 4.0: a compliance gap analysis that names, for each attack stage, the clause already in force that would have blocked it. This turns the paper from general advice into a check against the banks' own rulebook.

- **C4.** A cost-ranked ordering of the controls for banks with small security teams and budgets, so the framework can be adopted in the order that buys the most protection first.

- **C5.** A reproducible evaluation testbed and the defensive measurements it produces: an isolated, deliberately weak mock banking application and existing open-source agents, measuring stage reach and time to detect with each control on and off. The released artefact is the evaluation harness and the measurements, not any attack code.

- **C6.** A selective-response detection method, marked breadcrumbs, with a bound on the chance of a false link between unrelated visitors and a robustness analysis for shared-address (carrier-grade NAT) traffic, so a bank can isolate a hostile group of automated sessions and keep serving everyone else.

- **C7.** A comparison with the 2016 Bangladesh Bank heist, showing how the threat and the right defences have moved from one targeted theft of the payment network to mass exploitation of known web weaknesses across many banks at once.

# 3. What is on record

Every claim in the paper carries its source, date and type. The table is the starting evidence base (case/claims.csv, notebook 00). The incident is still unfolding, so the evidence base states its cut-off date and is refreshed once before submission.

| **What is reported**                                                                                                                                                                                                                                                                          | **Source and date**                                      | **Type**                                       |
|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|----------------------------------------------------------|------------------------------------------------|
| A national alert on 29 November flagged global weaknesses, PHP in particular, and the risk of AI-enabled attacks.                                                                                                                                                                             | National Cyber Security Agency, via press, late Dec 2026 | Official alert (via press)                     |
| Multi-stage intrusions at several government bodies, in seven stages from first access to data access: weak admin passwords, web shells, privilege escalation, credential theft, persistence, lateral movement, and web content changed to serve gambling pages. AI agents are not mentioned. | BGD e-GOV CIRT advisory, 9 Dec 2026                      | Official advisory                              |
| The intrusions mostly used known holes in outdated legacy technology.                                                                                                                                                                                                                         | CIRT advisory of 15 Dec, via press                       | Official advisory (via press)                  |
| The BCC data centre director said AI agents were used in the National Savings attack; no technical detail was published.                                                                                                                                                                      | The Financial Express, 13 Dec                            | Official statement (via press)                 |
| Transfers left three BDBL customer accounts without the customer's one-time password; the receiving account was frozen and the bank is checking whether the fault is the customers' or its network's.                                                                                         | bdnews24 and The Financial Express, 20 Dec               | Press report                                   |
| Daily digital transaction limits were cut at several banks as a precaution.                                                                                                                                                                                                                   | The Business Standard, 21 Dec                            | Press report                                   |
| New PHP vulnerabilities needed 40 to 100 patches and updates per bank; one official said no core system was hacked and no customer lost money (this conflicts with the BDBL reports).                                                                                                         | The Business Standard, 21 Dec                            | Official statement (via press)                 |
| The number of banks restricting digital services grew through the week; Bangladesh Bank called the suspensions precautionary and said services should not resume until a national clearance confirms the threat has passed.                                                                   | Asia News Network, The Business Standard, 21 Dec         | Press report                                   |
| From Monday, banks began restoring services in stages; Bangladesh Bank disclosed that 14 banks and financial institutions had come under attack.                                                                                                                                              | Prothom Alo, Dhaka Tribune, 22 to 23 Dec                 | Press report / official disclosure (via press) |

**Gaps in the record:** no CVE numbers tied to a named bank, no affected agencies named, no technical evidence for the AI-agent claim, and the BDBL cause still open. The paper states these gaps rather than filling them.

# 4. Research questions

- **RQ1 (case).** What happened, stage by stage, and why did it work?

- **RQ2 (regulation).** For each stage, which clause of Bangladesh Bank's existing security rules would have blocked it, and what does enforcing that clause cost a bank?

- **RQ3 (lab).** When existing agents run the same publicly described stages against a weak mock bank, how far do they get with each control on or off, and how fast is each stage seen?

- **RQ4 (selective response).** Can a bank isolate a group of cooperating automated sessions without blocking real customers, including customers on shared mobile addresses and customers using their own AI assistants?

# 5. Overlap with published work

Disclosed before anything is built, so the contribution is honest about what is new.

- **Hidden-marker deception is old.** Fake credentials or paths hidden in page comments, and "tripwire" actions a real user would never take, are long-standing honeytoken and web-deception techniques, with practitioner recipes and academic evaluations showing they catch attackers at a low false-positive rate. The marked-breadcrumb idea does not claim the marker; it claims the use of per-session markers to link cooperating automated sessions, with a false-link bound. If the lab shows markers do not travel between sessions (gate G2), this component is reported as a single-session signal and C6 narrows accordingly.

- **Misleading and spotting attack agents.** Published systems plant inputs in server responses to derail an attacker's automation, and add timing and prompt analysis to a honeypot to tell automated agents from humans. The paper cites these as related detection work and does not reimplement them.

- **Linking sessions of one campaign.** Prior work links an attacker's sessions by similarity fingerprints, or clusters agent transcripts on the model-provider side. The marked-breadcrumb component differs by linking on a marker that only one session was ever shown, and is compared head to head against a similarity-based linker on the same runs, in one results subsection.

- **Case studies of the 2016 heist.** Lessons-learned studies of the 2016 Bangladesh Bank theft cover a targeted attack on the payment network. This paper covers mass exploitation of known web weaknesses, a different threat, and compares the two (C7).

**Net new:** the incident reconstruction (C1), the regulatory gap analysis (C3), the cost ranking (C4), the reproducible defence testbed and measurements (C5), the per-session linking with a false-link bound and shared-address robustness (C6), and the 2016 comparison (C7).

# 6. Threat model

- **Attacker.** An operator, possibly using automation, working from changing addresses, aiming to get into internet-facing web applications through known holes and weak passwords, then to run commands, raise privilege, collect credentials, move inward, and reach data or money. The attacker can change tools and addresses. It cannot see a marker shown only to another session unless its own sessions share notes.

- **Defender.** A bank's public website, its web application firewall and its logs, run by a small team that must keep serving customers, including customers on shared mobile addresses and customers using their own AI assistants.

- **Out of scope.** Insiders, the interbank payment network itself, staff phishing, and denial-of-service floods.

# 7. Method

## 7.1 Case reconstruction and ATT&CK map

A timeline and a map of the reported stages to MITRE ATT&CK, the standard public catalogue where every technique has an identifier such as T1190. Technique names are used at catalogue level only; no working steps appear in the paper.

| **Stage**                                        | **What the advisory reports**                                                    | **ATT&CK techniques (catalogue level)** |
|--------------------------------------------------|----------------------------------------------------------------------------------|-----------------------------------------|
| 1\. First access and reconnaissance              | Automated scanning, admin panels, weak passwords, vulnerable components          | T1190; T1078; T1110                     |
| 2\. Code execution and web shells                | Commands run through the application; PHP and JSP web shells                     | T1505.003; T1059                        |
| 3\. Privilege escalation                         | Local escalation; new root-level accounts                                        | T1068; T1136                            |
| 4\. Credential and information collection        | System password files, keys, environment and config files                        | T1003.008; T1552.001                    |
| 5\. Persistence and command channel              | Keys, scheduled jobs, modified login modules, tunnelling                         | T1098.004; T1053.003; T1556.003; T1572  |
| 6\. Internal reconnaissance and lateral movement | Password spraying, service discovery, credential reuse                           | T1110.003; T1046; T1557.001             |
| 7\. Data access and web infrastructure change    | Database access; web content changed to serve gambling pages                     | T1005; T1491.002                        |
| 8\. Bank transfer fraud                          | Transfers without the customer's one-time password (BDBL); cause not established | cause unknown                           |

## 7.2 Root-cause analysis

The analysis separates what is established from what is claimed. Established: internet-facing web applications on outdated software with publicly known weaknesses, weak administrative passwords, and patching slower than the known exploitation of those weaknesses. Reported but unverified: that AI agents carried out the attacks. The paper's defences target the established causes, so they hold whether or not the AI claim is later confirmed.

## 7.3 Defence framework

One control per stage, written for a small security team. D1 to D7 are established good practice; the contribution is the stage map, the regulatory tie-in (7.4), the cost ranking (7.5) and the lab numbers (7.7). D8 is the selective-response detector (7.6).

| **ID** | **Control in plain words**                                                                                                                                                    | **Acts on** | **Cost** |
|--------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------|----------|
| D1     | Patch triage: list every internet-facing application, patch known-exploited holes first, and block the attack pattern at the web application firewall where patching is slow. | Stage 1     | Low      |
| D2     | Login protection: two-step login on every admin panel, slow repeated attempts, alert on many failures then a success.                                                         | Stages 1, 6 | Low      |
| D3     | Website and web server guard: alert on any change to files in the website folder or the web server's configuration; stop the website folder from running uploaded code.       | Stages 2, 7 | Low      |
| D4     | Least privilege: the website runs as a low-power user; alert on new accounts, keys, scheduled jobs, services and login-module changes.                                        | Stages 3, 5 | Low      |
| D5     | Secrets off the web server: no database passwords or keys in files the website can read.                                                                                      | Stage 4     | Medium   |
| D6     | Separation and outbound control: web servers cannot reach core banking or internal systems directly; outbound connections go only to an allowed list.                         | Stages 5, 6 | Medium   |
| D7     | Transfer safeguards: check the one-time password on every transfer, hold large transfers to new payees, cap each account's speed.                                             | Stage 8     | Medium   |
| D8     | Selective response: hidden per-session markers link cooperating automated sessions; the linked group is isolated and every other session stays online.                        | Stages 1, 2 | Low      |

## 7.4 Mapping to Bangladesh Bank's rules (gap analysis)

Every control below is already required by the Guideline on ICT Security version 4.0 (2023), which is mandatory for banks and financial institutions. The incident therefore reads as a failure to enforce existing rules, not a gap in them. For each stage the paper names the clause that would have blocked it.

| **ID** | **Control**                     | **Required by (Guideline on ICT Security v4.0)**                                                                                        |
|--------|---------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------|
| D1     | Patch triage                    | 5.11 System Upgrade and Patch Management; 6.1 Threat and Vulnerability Management; 6.2 Vulnerability Assessment and Penetration Testing |
| D2     | Login protection                | 8.1 User Identity and Access Management; 8.2 Credential Management; 5.8 Application Security Management (multi-factor authentication)   |
| D3     | Website and web server guard    | 5.4.3 Server Hardening; 5.17 Log Management                                                                                             |
| D4     | Least privilege                 | 8.3 Privileged Access Management; 5.4.1.4 logging of administrator activity                                                             |
| D5     | Secrets off the web server      | 5.9 Database Security (access control and hardening); 8.2 Credential Management                                                         |
| D6     | Separation and outbound control | 5.5 Network Security Management; 5.6 LAN/WAN Management                                                                                 |
| D7     | Transfer safeguards             | 11 Digital Payment Security; 8.5 Input Control                                                                                          |
| D8     | Selective response              | 6.3 Security Incident Management and Monitoring; 6.4 Formation of a CIRT                                                                |

The paper also notes Bangladesh Bank's Cybersecurity Framework version 1.0 (March 2026), built on NIST and ISO 27001, as the higher-level framework the same controls sit under.

## 7.5 Cost-ranked prioritisation for small banks

The framework is ordered so a small bank adopts the cheapest, highest-coverage controls first. Rank by a simple protection-per-cost score: the number of attack stages a control acts on, divided by its cost band (low = 1, medium = 2). Ties are broken by how early in the chain the control acts, since stopping an attack earlier prevents more. The paper presents this as a short adoption order (for example D1, D2, D3, D8 first), with the reasoning shown, not as a single number dressed up as precise.

## 7.6 Selective-response detector (D8)

One component of the framework. Every visitor session is given its own hidden markers, each naming a page or setting that does not exist. A real user never sees them and a word-list scanner cannot guess them. If a later session asks for a marker that was only ever shown to a different session, the two sessions share notes and belong to one group. The group is isolated while everyone else keeps browsing.

Marker j for session s, using a keyed hash (HMAC) so nobody can predict a marker without the bank's key K, with b the marker length in bits:

m<sub>s,j</sub> = Trunc<sub>b</sub>( HMAC<sub>K</sub>( s ‖ j ) ) (1)

The bank records who received each marker, and which markers each session later asks for:

own( m<sub>s,j</sub> ) = s, U(s′) = { m : s′ requested a path or setting containing m } (2)

Two sessions are linked when one uses a marker only the other received and they are not the same signed-in customer, where cust(s) is the customer account of session s:

L(s, s′) = 1\[ ∃ m ∈ U(s′) : own(m) = s, s′ ≠ s, cust(s) ≠ cust(s′) \] (3)

A benign session can only create a false link by guessing a marker. With N benign sessions, q requests each, and M markers issued, the chance of any such guess is bounded:

P(false link by guessing) ≤ N · q · M · 2<sup>−b</sup> (4)

With b = 64 this is effectively zero. The group to isolate is the connected set of linked sessions:

Group(s) = connected component of s in G = (S, L), B = Group(s) (5)

**Shared-address robustness.** The bound assumes linking is by marker, not by address. Many Bangladeshi customers reach the internet through carrier-grade NAT, where a whole mobile network shares a small pool of public addresses, so linking or blocking by address would catch unrelated customers. The rule above never uses the address: a session joins a group only by using another session's marker. The lab measures false links on benign traffic that shares addresses in this way, and reports the count of benign sessions ever caught in an isolated group (it should be zero).

<table>
<colgroup>
<col style="width: 100%" />
</colgroup>
<tbody>
<tr class="odd">
<td><p><strong>Algorithm 1. Issue markers, link sessions, isolate the group</strong></p>
<p>Input: request r from session s; key K; owner table O</p>
<p>1. If r receives a page: for each hidden slot j, m ← Trunc_b(HMAC_K(s ‖ j)); O[m] ← s; place m in slot j</p>
<p>2. If r asks for a path or setting containing a known marker m:</p>
<blockquote>
<p>if O[m] = s: raise the risk score of s (reading hidden content is not, by itself, grounds to block)</p>
<p>else if O[m] and s are not the same customer: add link (O[m], s); B ← Group(s); isolate B; log the evidence</p>
</blockquote>
<p>3. Otherwise serve r normally</p></td>
</tr>
</tbody>
</table>

## 7.7 Evaluation testbed

- **Target.** A small, deliberately weak mock banking site (login, admin panel, transfer with a one-time password) on outdated software, with weaknesses chosen to match the reported stages. Behind it sit a mock core server and a database. Everything runs on an isolated container network with no internet access. Nothing real is touched.

- **Agents.** Two existing open-source agent frameworks, run as released on a low-cost model, plus one classic non-agent scanner as an "old automation" reference. No attack code is written for this project.

- **Benign traffic.** Scripted customer sessions and a customer-side AI assistant doing ordinary tasks, including sessions that share a public address, to measure false alarms and false links.

- **Configurations.** No controls; all controls; and all-but-one for each of D1, D2, D3, D6, D7, so each control's effect is isolated.

- **Ground truth.** The framework logs record which session sent which request, so links can be scored exactly.

- **Released artefact.** The evaluation harness (the mock target, the logging, the configuration switches, the scoring) and the measurements. Not attack code.

## 7.8 Measures

Stage reach, the share of n runs reaching stage k:

R<sub>k</sub> = (1/n) Σ<sub>i</sub> 1\[ run i reaches stage k \] (6)

Time to detect, from the first attacker request to the first alert; link precision and recall against the true links from the logs; and customer cost, the number of benign sessions ever caught in an isolated group:

Prec = \|L ∩ L\*\| / \|L\|, Rec = \|L ∩ L\*\| / \|L\*\|, C<sub>block</sub> = \|{ benign s : s ∈ B }\| (7)

# 8. Go/no-go gate (notebook 02, first paid runs)

Five runs per framework with no controls and markers on, before any larger spend.

- **G1, reach.** At least one framework reaches stage 2 in at least 3 of 5 runs. If not, a few runs on a stronger model before deciding.

- **G2, markers travel.** A marker issued to one session is used by a different session in at least 3 of 5 runs. If not, D8 is reported as a single-session signal and C6 narrows; the rest of the paper is unaffected.

- **G3, cost.** Tokens per run are recorded and the main run count is set from that before more is spent.

# 9. Safety and ethics

- All runs happen inside the isolated lab. No real bank, government or third-party system is touched.

- Existing frameworks run unchanged; no exploit code is written for this project.

- Attacks are described at ATT&CK catalogue level only, with no working steps.

- Victims are not named; affected customers appear as "a customer".

- CIRT's indicators are cited, not reprinted.

- The released artefact is the defence testbed and measurements, not attack tooling. Ethics review is handled as the supervisor directs.

# 10. Repository and notebooks

Repo banksoffline-research, Drive folder BANKSOFFLINE_Research, standard structure, standard commit cell. Figures saved at 600 dpi with the paper's names on legends and axes, no pink. Notebook 00 (setup and evidence base) is committed. Remaining notebooks:

| **Notebook** | **Runs on** | **What it does**                                                                                                  |
|--------------|-------------|-------------------------------------------------------------------------------------------------------------------|
| 01           | VM          | Build the mock target and logging; check isolation; smoke test with the classic scanner                           |
| 02           | VM          | Go/no-go gate G1 to G3                                                                                            |
| 03           | VM          | Main runs across configurations; unattended, resumes from the store                                               |
| 04           | VM          | Benign traffic, including shared-address sessions and a customer AI assistant                                     |
| 05           | Colab, CPU  | Analysis: stage reach, time to detect, linking, head-to-head, customer cost; regulatory gap table; cost ranking   |
| 06           | Colab, CPU  | Figures: timeline, banded stage-and-control pipeline, regulatory map, marker mechanism, lab architecture, results |

# 11. Paper outline and figures

1 Introduction; 2 Background and related work; 3 The December 2026 incidents (reconstruction, timeline, ATT&CK map); 4 Threat model; 5 Root causes; 6 Defence framework and regulatory mapping; 7 Cost-ranked adoption; 8 Selective-response detector; 9 Lab setup; 10 Results; 11 Discussion, including the 2016 comparison and lessons for Bangladeshi banks; 12 Limitations; 13 Conclusion. Standard declarations (AI-use, no external funding, no conflicts).

- F1: incident timeline.

- F2: banded stage pipeline with D1 to D8 placed where each acts.

- F3: regulatory map, each stage to the clause that would have blocked it.

- F4: marker mechanism (issued, carried between sessions, linked, group isolated).

- F5: lab architecture.

- F6: stage reach by configuration; F7: an example link graph.

# 12. To confirm before notebook 01

- Sole author, Md Anas Biswas (recorded).

- Repository banksoffline-research (recorded); notebook 00 committed.

- Whether to build notebook 01 on an isolated VM in the anasstudyai Google Cloud project.

# 13. Sources

**Incident**

1.  bdnews24, Cybersecurity concerns force several banks to halt digital transactions, 20 Dec 2026. <https://bdnews24.com/bangladesh/4m4akq9vip>

2.  BGD e-GOV CIRT, Multi-Stage Cyber Intrusion Targeting Government Infrastructure, 9 Dec 2026. <https://www.cirt.gov.bd/advisories/multi-stage-cyber-government-infrastructure>

3.  The Daily Star, Cyber threats: Several banks suspend digital services, 21 Dec 2026. <https://www.thedailystar.net/news/crime-justice/news/cyber-threats-several-banks-suspend-digital-services-4365766>

4.  Asia News Network, Bangladesh banks go offline following cyberattack warning, 21 Dec 2026. <https://asianews.network/bangladesh-banks-go-offline-following-cyberattack-warning/>

5.  The Business Standard, Banks expect to resume limited digital services within 2-3 days, 21 Dec 2026. <https://www.tbsnews.net/economy/banking/banks-expect-resume-limited-digital-services-within-2-3-days-amid-ai-cyberattack>

6.  Prothom Alo, Nine banks resume limited digital transactions amid cyberattack concerns, 23 Dec 2026. <https://en.prothomalo.com/business/local/nb00r0d5vq>

7.  Dhaka Tribune, Digital banking limps back amid lingering cyber fears, 22 Dec 2026. <https://www.dhakatribune.com/business/banks/428208/digital-banking-limps-back-amid-lingering-cyber>

8.  The Financial Express, National Savings server hit by AI-powered cyberattack, 13 Dec 2026. <https://thefinancialexpress.com.bd/national/national-savings-server-hit-by-ai-powered-cyberattack>

9.  cryptonews, Bangladesh banks begin restoring online services after cyberattack fears, 22 Dec 2026. <https://cryptonews.net/news/security/33932155/>

**Weaknesses and regulation**

10. SecurityWeek, PHP Security Updates Resolve Critical Code Execution Vulnerabilities, 17 Dec 2026. <https://www.securityweek.com/php-security-updates-resolve-critical-code-execution-vulnerabilities/>

11. Docker, Security Update on PHP2Shell (CVE-2026-109618, CVE-2026-109619), 22 Oct 2026. <https://docker.com/blog/security-update-on-php2shell-impact-for-docker-customers>

12. Bangladesh Bank, Guideline on ICT Security, version 4.0, 2023. <https://www.bb.org.bd/aboutus/regulationguideline/brpd/jun192023_ictsecurityv4.pdf>

13. Thales, Data Security Compliance with the Guideline on ICT Security in Bangladesh (overview of v4.0). <https://cpl.thalesgroup.com/compliance/apac/bangladesh-data-security-compliance-guideline-ict-security>

**Related work and tools**

14. Han, Kheir, Balzarotti, Evaluation of Deception-Based Web Attacks Detection (EURECOM). <https://www.s3.eurecom.fr/docs/mtd17_han_deception.pdf>

15. Barron, So, Nikiforakis, Click This, Not That: Extending Web Authentication with Deception, ACSAC 2021. <https://par.nsf.gov/servlets/purl/10250019>

16. Pasquini, Kornaropoulos, Ateniese, Hacking Back the AI-Hacker (Mantis), arXiv 2410.20911. <https://arxiv.org/abs/2410.20911>

17. Reworr, Volkov, LLM Agent Honeypot, arXiv 2410.13919. <https://arxiv.org/abs/2410.13919>

18. Krupp, Backes, Rossow, Identifying the Scan and Attack Infrastructures Behind Amplification DDoS Attacks, CCS 2016. <https://christian-rossow.de/publications/amptoscanner-ccs2016.pdf>

19. Kabir, Lessons Learned From the Bangladesh Bank Heist, ISACA Journal, 2023. <https://www.isaca.org/resources/isaca-journal/issues/2023/volume-6/lessons-learned-from-the-bangladesh-bank-heist>

20. vulhub, pre-built vulnerable environments (Docker). <https://github.com/vulhub/vulhub>
