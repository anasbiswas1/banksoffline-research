*Bangladesh's December 2026 banking cyber incidents: a regulation-grounded defence framework, with the detection method evaluated on traffic*

Prepared for Md Anas Biswas, 23 December 2026. Evidence cut-off: 23 December 2026. Target venue: AIUB Journal of Science and Engineering (AJSE).

**Change from v2:** the empirical half is redesigned so it needs no deliberately weak target and no penetration agents. The paper's novel component, the marked-breadcrumb detector (D8), is measured on traffic: how well it links cooperating automated sessions and, above all, how rarely it catches real customers. The known controls D1 to D7 are backed by an analytical coverage model instead of live attacks. Nothing in the method executes an intrusion. This trades the "how far did attackers get" headline for a measured customer-cost result, which is the number a reviewer will actually doubt and the one the existing deception literature never reported.

# 1. The paper in one paragraph

In December 2026 a wave of cyber incidents pushed dozens of Bangladeshi banks to switch off or limit their digital services, because they could not tell attackers from customers. This paper rebuilds the incidents from public sources, maps them to a standard public catalogue of attacker techniques, and finds the root causes: old web software with publicly known holes, weak administrative passwords, and slow patching. It sets out a defence framework with one control for each stage, ties every control to the clause of Bangladesh Bank's own security rules that already requires it, and ranks the controls for small budgets. It then measures the one new control, a selective-response detector that gives each visitor hidden per-session markers and links the sessions that share them, on generated traffic that mixes normal customers, customers behind shared mobile addresses, legitimate automated clients, and clients that reuse markers across sessions. The headline measurement is how often the detector would wrongly catch a real customer, which is close to the question that forced the banks offline in the first place.

# 2. Contributions

Seven contributions. C1 to C4 and C7 are complete and committed; C5 and C6 are the redesigned empirical work.

- **C1.** The first structured reconstruction of the December 2026 Bangladeshi banking cyber incidents, from public advisories and press reports, mapped to MITRE ATT&CK, with a dated evidence base that keeps advisory fact separate from press claim and records conflicts. (Committed: notebooks 00, 01.)

- **C2.** A root-cause analysis tying the incidents to published, known weaknesses, and treating the "AI agent" claim as a reported statement rather than an established fact. (Committed.)

- **C3.** A stage-by-stage defence framework (D1 to D7) checked against the full text of Bangladesh Bank's Guideline on ICT Security v4.0 (2023) and Cybersecurity Framework v1.0 (2026): a gap analysis that names, for each stage, the clause already in force that would have blocked it. Of 31 control elements, 24 are required (22 by the guideline in force during the incident), 5 are partly covered and 2 appear in neither document. (Committed: notebook 01b.)

- **C4.** A cost-ranked order of adoption for banks with small security teams. (Committed.)

- **C5.** A traffic-based evaluation of the selective-response detector (D8): its false-link rate, its customer cost (real sessions wrongly caught), and its linking precision and recall, measured against normal customers, customers behind shared mobile addresses, legitimate automated clients, and clients that reuse markers across sessions. With two ablations: linking by marker against linking by address, and linking by marker against a similarity-based linker. No weak target and no attack agents.

- **C6.** An analytical coverage model that scores D1 to D7 by how much of the attack chain each control cuts off, giving the framework quantitative backing with no live attack.

- **C7.** A comparison with the 2016 Bangladesh Bank heist, showing how the threat and the right defences moved from one targeted theft to mass exploitation of known web weaknesses. (Committed.)

# 3. Research questions

- **RQ1 (case).** What happened, stage by stage, and why did it work? (Answered in C1, C2.)

- **RQ2 (regulation).** For each stage, which clause of Bangladesh Bank's rules would have blocked it, and what does enforcing it cost? (Answered in C3, C4.)

- **RQ3 (detector).** Can hidden per-session markers link cooperating automated sessions and isolate that group while almost never catching a real customer, including customers on shared mobile addresses and customers using legitimate automated clients?

- **RQ4 (coverage).** Across the reconstructed attack chain, how much does each control, and the set as a whole, cut off?

# 4. Overlap with published work

Disclosed before the method is built.

- **Hidden-marker deception is old.** Fake credentials or paths hidden in page comments, and tripwire actions a real user would never take, are long-standing honeytoken and web-deception techniques, with practitioner recipes and academic evaluations showing they catch attackers at a low false-positive rate. This paper does not claim the marker. It claims per-session markers used to link cooperating sessions, and, as the measured result, the false-link and customer-cost numbers on realistic benign traffic that the earlier work never reported.

- **Linking sessions of one campaign.** Prior work links an attacker's sessions by similarity fingerprints, or clusters agent transcripts on the model-provider side. The detector here links on a marker that only one session was ever shown, and is compared head to head against a similarity-based linker on the same traffic.

- **What is new:** the incident reconstruction (C1), the two-rulebook gap analysis (C3), the cost ranking (C4), the measured false-link and customer-cost results for per-session marker linking, with the shared-address and legitimate-automation cases (C5), the coverage model (C6), and the 2016 comparison (C7).

# 5. Threat model

- **What the detector must separate.** On one side, a real customer's session, including customers who reach the bank through a shared mobile address (carrier-grade NAT, where many users share one public address) and customers whose own software reads pages on their behalf. On the other side, an automated client that reads served content and reuses a hidden marker across sessions or addresses, possibly coordinated across several clients.

- **Modelled by behaviour, not by intrusion.** The paper models only the observable, non-exploitative behaviour the detector keys on: reading a page and reusing its markers. It does not model, build or run exploitation. The detector's task is to tell marker reuse apart from benign traffic.

- **Defender.** A bank's public website, its web application firewall and its logs, run by a small team that must keep serving everyone, shared-address and automated-but-legitimate customers included.

# 6. Method

Sections 6.1 to 6.4 are complete and committed; they are summarised here for context. Sections 6.5 to 6.7 are the new work.

## 6.1 to 6.4 (committed)

- **6.1 Reconstruction and ATT&CK map.** Timeline and the seven reported stages mapped to catalogue techniques, at catalogue level only, with no working steps.

- **6.2 Root causes.** Known web weaknesses, weak passwords, slow patching; the AI-agent claim kept as reported, not established.

- **6.3 Framework and regulatory map.** D1 to D8, each element marked required, recommended, partly covered or absent against the two Bangladesh Bank documents, with the enforcement table limited to rules in force during the incident.

- **6.4 Cost-ranked order.** Adoption order by stages prevented per unit of cost; D8 enters the order only from the measurement below.

## 6.5 Selective-response detector (D8)

Every visitor session is given its own hidden markers, each naming a page or setting that does not exist. A real user never sees them; a word-list scanner cannot guess them. If a later session asks for a marker that was only ever shown to a different session, the two sessions share notes and belong to one group, and the group is isolated while everyone else keeps browsing.

Marker j for session s, with a keyed hash (HMAC) so nobody can predict a marker without the bank's key K, b the marker length in bits:

m<sub>s,j</sub> = Trunc<sub>b</sub>( HMAC<sub>K</sub>( s ‖ j ) ) (1)

Owner table and the markers each session later asks for:

own( m<sub>s,j</sub> ) = s, U(s′) = { m : s′ requested a path or setting containing m } (2)

Two sessions are linked when one uses a marker only the other received and they are not the same signed-in customer, where cust(s) is the customer account of session s:

L(s, s′) = 1\[ ∃ m ∈ U(s′) : own(m) = s, s′ ≠ s, cust(s) ≠ cust(s′) \] (3)

A benign session can create a false link only by guessing a marker. With N benign sessions, q requests each and M markers issued:

P(false link by guessing) ≤ N · q · M · 2<sup>−b</sup> (4)

The group to isolate is the connected set of linked sessions; the rule never uses the address, which is what keeps shared-address customers safe:

Group(s) = connected component of s in G = (S, L), B = Group(s) (5)

## 6.6 Evaluation on traffic (the new experiment)

A plain web application serves ordinary pages carrying hidden markers. It is not a weak target: it has no planted holes and nothing is exploited. The study generates traffic, runs the detector over the request log, and scores it against the known truth of which sessions cooperated.

| **Traffic class**               | **What it is**                                                                                                                                                                                                               |
|---------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| B1 normal customers             | Scripted customer sessions reading pages and submitting forms, each a distinct customer, no marker reuse.                                                                                                                    |
| B2 shared-address customers     | Many B1-style sessions sharing one public address, as on a mobile network, to test that linking is by marker and not by address.                                                                                             |
| B3 legitimate automated clients | Scripted assistant-style clients doing ordinary banking tasks (check balance, pay a bill) that read pages; tests whether honest automation trips the detector. Optionally a real lightweight agent, with minimal paid calls. |
| B4 verified crawlers            | Search-engine-style readers that follow links; handled by a verified-crawler allowlist so their marker reads do not cause links.                                                                                             |
| H1 marker-reusing client        | A scripted client that reads a page, takes a hidden marker and requests it from another session or address. This is the exact mechanical behaviour the detector keys on; it exploits nothing.                                |
| H2 coordinated readers          | Several H1 clients where one reads and others reuse the marker, to test that the detector links them into one group.                                                                                                         |

**Ground truth.** The generator records which sessions belong to one client or coordinated set, so every link the detector makes can be scored right or wrong.

**Parameters and ablations.** Marker length b is swept to show the false-link bound in practice. Two ablations run on the same traffic: (a) linking by marker against linking by shared address, which should catch many B2 customers and shows the failure D8 avoids; (b) linking by marker against a similarity-based linker built from timing and request shape, the head-to-head from the earlier design, now on traffic.

**Why this is safe to build.** No weak target, no exploitation, no penetration agents, no intrusion chain. The work is detection instrumentation plus generated benign traffic plus one mechanical marker-reuse client. It runs on CPU; paid model calls are optional and kept minimal.

## 6.7 Coverage model for D1 to D7

The attack chain is modelled as an ordered set of stages (the reconstruction's stages 1 to 7, plus the separate fraud step). Each control is mapped, from the ATT&CK map, to the stages it stops or exposes. For a configuration of controls, the model computes how much of the chain is cut off, counting a stage as reached only if every earlier stage was neither stopped nor detected. This gives a coverage score per control and per configuration with no live attack. It is a model, and the Limitations section says so.

# 7. Measures

Link precision and recall over session pairs, against the true cooperation L\*:

Prec = \|L ∩ L\*\| / \|L\|, Rec = \|L ∩ L\*\| / \|L\*\| (6)

Customer cost, the number of benign sessions ever caught in an isolated group (the headline number, and it should be zero or near it):

C<sub>block</sub> = \| { benign s : s ∈ B } \| (7)

Chain coverage, the share of modelled attack paths cut off under a configuration c of controls:

Cov(c) = 1 − ( reachable paths under c / all paths ) (8)

# 8. Experiment notebooks

All CPU; no weak target, no exploitation, no penetration agents. Repo banksoffline-research, standard structure, standard commit cell, figures at 600 dpi with the paper's names, no pink. Notebooks 00, 01 and 01b are committed.

| **Notebook** | **What it does**                                                                                                                                                                                                                                                                     |
|--------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| 02           | Detector and traffic: marker issuing and linking logic in src/; generate traffic classes B1 to B4, H1, H2 with recorded ground truth; run the detector; write link precision and recall, false-link rate and customer cost, plus the two ablations, across a sweep of marker length. |
| 03           | Coverage model: map controls to stages, compute coverage per control and per configuration, write the results.                                                                                                                                                                       |
| 04           | Figures F4 to F7, and re-emit F3 with the whole-number axis fix.                                                                                                                                                                                                                     |

# 9. Safety and scope

- No deliberately weak target; the test application serves ordinary marked pages.

- No exploitation, no penetration agents, no intrusion chain is built or run.

- The positive class is a scripted client that reuses markers, a benign mechanical behaviour, not an attacker that breaks in.

- All traffic is synthetic, or drawn from the author's own earlier benign-agent data; no real systems, no personal data, no people.

- Because there is no exploitation and no human-subjects element, the dual-use and ethics concerns of a live attack testbed do not arise; the paper still carries a short responsible-research note.

- Attacks in the case study stay at ATT&CK catalogue level; victims appear as "a customer".

# 10. Paper outline and figures

1 Introduction; 2 Background and related work; 3 The December 2026 incidents; 4 Threat model; 5 Root causes; 6 Defence framework and regulatory mapping; 7 Cost-ranked adoption; 8 Selective-response detector; 9 Evaluation (detector on traffic, and coverage model); 10 Results; 11 Discussion, with the 2016 comparison and lessons for Bangladeshi banks; 12 Limitations; 13 Conclusion. Standard declarations (AI-use, no external funding, no conflicts).

- F1 incident timeline; F2 stage-and-control pipeline; F3 regulatory map (committed).

- F4 marker mechanism: issued per session, reused by a cooperating session, linked, group isolated.

- F5 detector result: customer cost and false-link rate against marker length, and marker linking against address linking on shared-address traffic.

- F6 coverage model: chain cut off per control and per configuration.

- F7 an example link graph: one isolated group against untouched benign sessions.

# 11. To confirm before notebook 02

- Sole author, Md Anas Biswas (recorded).

- Whether to include a real lightweight assistant client in class B3 (small, optional paid calls) or keep B3 fully scripted (free).

- Whether to reuse the Unexplained Traffic benign-agent data for class B3, or generate fresh.

# 12. Sources

**Incident and regulation (full list in the repository evidence base)**

1.  bdnews24, Cybersecurity concerns force several banks to halt digital transactions, 20 Dec 2026. <https://bdnews24.com/bangladesh/4m4akq9vip>

2.  BGD e-GOV CIRT, Multi-Stage Cyber Intrusion Targeting Government Infrastructure, 9 Dec 2026. <https://www.cirt.gov.bd/advisories/multi-stage-cyber-government-infrastructure>

3.  Prothom Alo, Nine banks resume limited digital transactions amid cyberattack concerns, 23 Dec 2026. <https://en.prothomalo.com/business/local/nb00r0d5vq>

4.  Bangladesh Bank, Guideline on ICT Security, version 4.0, 2023. <https://www.bb.org.bd/aboutus/regulationguideline/brpd/jun192023_ictsecurityv4.pdf>

5.  Bangladesh Bank, Cybersecurity Framework, version 1.0, 2026. <https://www.bb.org.bd/aboutus/regulationguideline/brpd/Cybersecurity%20Framework.pdf>

**Related work**

6.  Han, Kheir, Balzarotti, Evaluation of Deception-Based Web Attacks Detection (EURECOM). <https://www.s3.eurecom.fr/docs/mtd17_han_deception.pdf>

7.  Barron, So, Nikiforakis, Click This, Not That: Extending Web Authentication with Deception, ACSAC 2021. <https://par.nsf.gov/servlets/purl/10250019>

8.  Krupp, Backes, Rossow, Identifying the Scan and Attack Infrastructures Behind Amplification DDoS Attacks, CCS 2016. <https://christian-rossow.de/publications/amptoscanner-ccs2016.pdf>

9.  Kabir, Lessons Learned From the Bangladesh Bank Heist, ISACA Journal, 2023. <https://www.isaca.org/resources/isaca-journal/issues/2023/volume-6/lessons-learned-from-the-bangladesh-bank-heist>
