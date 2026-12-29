# Compliance references

[`lib/data/controls.tsv`](../lib/data/controls.tsv) links findings to four
sources:

| Column | Source |
|--------|--------|
| 3 | NIST SP 800-53 Rev. 5 controls and CIS Controls v8 safeguards |
| 4 | [ISO/IEC 27001:2022](https://www.iso.org/standard/27001), Annex A control numbers |
| 5 | [Directive (EU) 2022/2555](https://eur-lex.europa.eu/eli/dir/2022/2555/oj) (NIS2), points of Article 21(2) |

A reference means: this finding is about the same subject as this control. It
does not mean that the control is met or not met. The mapping is indicative and
made by the project. No certification body or authority has reviewed it.

## What anzen can show

- Technical evidence for some controls: the state of one host or cluster at
  the time of the run, such as pending updates, open ports, SSH settings,
  audit logging, expired certificates or administrator rights.
- A list of weak points with a proposed fix for many of them, and changes
  between runs when the history or a baseline is used.

## What anzen cannot show

- **Organisational measures.** Policies, risk assessment, supplier contracts,
  training, staff screening, incident procedures and recovery tests are
  documents and practice, not host settings.
- **Coverage.** It sees only the hosts it runs on. It does not know which
  systems are in scope, and most physical controls (A.7) are outside its view.
- **Certification.** ISO/IEC 27001 certifies a management system, after an
  audit by a certification body. Annex A is only a part of the standard.
- **Legal compliance.** NIS2 applies through the national law of each member
  state. Whether an organisation is covered, and what it has to do, is a
  question for that law and a legal adviser.

A run without FAIL or WARN lines is therefore not proof of compliance, and a
finding is not proof of a breach.

## NIS2 Article 21(2)

The wording of the points is shortened; the directive has the full text.

| Point | Subject | Related anzen checks |
|-------|---------|----------------------|
| (a) | Policies on risk analysis and information system security | No technical check |
| (b) | Incident handling | Audit logging, sudo and PowerShell logging, time synchronisation, recent logins, intrusion prevention, indicators of compromise. The response itself is not checked |
| (c) | Business continuity, backup management, disaster recovery, crisis management | Proxmox VE guests without a backup job (`proxmox` plugin). Restores and recovery plans are not checked |
| (d) | Supply chain security | No technical check |
| (e) | Security in acquisition, development and maintenance, including vulnerability handling | Updates, known vulnerabilities, container images, SSH, kernel, container and service configuration, firewall, open ports, malware protection, external scan, changes since the last run |
| (f) | Policies and procedures to assess the effectiveness of the measures | No check of its own. Reports over time can be one input to such an assessment |
| (g) | Basic cyber hygiene practices and training | Updates only. Awareness and training are not checked |
| (h) | Policies and procedures on cryptography and encryption | TLS certificates and protocols, trust stores, disk encryption (FileVault, BitLocker). The policies are not checked |
| (i) | Human resources security, access control policies, asset management | Accounts, sudo, passwords, administrator rights, file permissions, exposed secrets, screen lock. Human resources and the asset inventory are not checked |
| (j) | Multi-factor or continuous authentication, secured communications | Proxmox VE logins without a second factor (`proxmox` plugin). Other logins and communication systems are not checked |

## How the references were chosen

- One to three references per line, the closest ones only.
- The NIS2 point follows the annex of
  [Implementing Regulation (EU) 2024/2690](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj),
  which sorts technical topics by point: logging and monitoring under (b),
  configuration, patches, network security and malware protection under (e),
  access rights under (i). That regulation binds only certain providers, such
  as cloud, DNS and managed service providers. For others it is a guide to
  the meaning of the points.
- Updates also refer to (g), because recitals 49 and 89 of the directive name
  software updates as a basic cyber hygiene practice.
- The ISO numbers were compared with the
  [ENISA mapping table](https://www.enisa.europa.eu/publications/nis2-technical-implementation-guidance)
  for that regulation. They differ where another control describes the finding
  better: missing updates refer to A.8.8 (technical vulnerabilities).
- Control numbers are those of the 2022 edition: A.5.1-A.5.37, A.6.1-A.6.8,
  A.7.1-A.7.14 and A.8.1-A.8.34. The text of the controls is copyrighted and
  not part of this project.

The first matching line gives the references for the whole finding, so a broad
line such as "Container Security" is less exact than a specific one. A section
without a line has no references.
