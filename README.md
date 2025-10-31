# 🧩 **Mini-Project-Final – Tamim Shamal**

> **Incident Source:** Microsoft Defender for Endpoint (MDE)  
> **Incident Title:** *Hands-on keyboard attack was launched from a compromised account (Attack Disruption)*  
> **Severity:** High | **Status:** Contained | **Tags:** Lateral Movement, Attack Disruption  
> **Date Range:** October 27–30, 2025  
> **Platform:** Windows Endpoint – `AvestaVM`  
> **Analyst:** Tamim Shamal  

---

## 🧠 1. Executive Summary

On **October 28, 2025**, a **hands-on keyboard attack** was detected on endpoint **`AvestaVM`**, executed by compromised user **`avestam`**. The attacker performed interactive actions using **PowerShell**, **cmd.exe**, and **reg.exe** to establish persistence, conduct reconnaissance, and potentially move laterally toward internal IP **`10.0.0.75`**.

**Microsoft Defender for Endpoint (MDE)** correlated these activities into a **high-severity incident**, automatically **contained** the affected device, and disrupted further attacker actions.

**Root Cause:** Compromise of user credentials (`avestam`) followed by manual operator actions from an interactive session on `AvestaVM`.

---

## 💻 2. Assets Involved

| Category | Details |
|---|---|
| **User Account** | `avestam` |
| **Affected Device** | `AvestaVM` |
| **Internal IP Detected** | `10.0.0.75` |
| **Session Window** | Oct 28, 2025, 11:04:08 PM → 11:24:01 PM |
| **Artifacts Detected** | 4 Processes, 9 Files, 4 Registry Values, 1 IP address |
| **Containment Status** | Device automatically contained by Defender |

---

## ⚠️ 3. Alert Timeline

| Time (UTC) | Alert Title | Description |
|---|---|---|
| 22:32 | Suspicious Network Share Discovery | Enumeration of network shares – indicative of lateral movement. |
| 22:32 | Suspicious Process Discovery | System reconnaissance and process enumeration detected. |
| 23:12 | Suspicious behavior by cmd.exe | Manual command-line execution consistent with attacker activity. |
| 23:12 | Compromised account conducting hands-on keyboard attack | Confirmed interactive session by attacker using `avestam`. |
| 23:12 | Suspicious PowerShell command line | Malicious PowerShell invocation with unsigned scripts. |
| 23:12 | Potential human-operated malicious activity | Correlated operator-driven event (post-compromise). |
| 23:12 | Meterpreter post-exploitation tool detected | Confirmed post-exploitation activity. |
| — | **Containment** | `AvestaVM` marked as contained by MDE automated response. |

---

## 🔍 4. Investigation Findings

### 4.1 Execution (Operator Activity)
- Repeated **PowerShell** invocations with flags such as:  
  `-ExecutionPolicy AllSigned -NoProfile -NonInteractive -Command "& {...}"`
- Parents included **explorer.exe** and **senseir.exe**, indicating **interactive** execution context.

### 4.2 Persistence (Registry & Startup)
- **cmd.exe / reg.exe** used to modify **HKCU Run/RunOnce** keys.  
- Files and scripts copied into **Startup** directories to ensure execution upon login.  
- Mapped to **MITRE ATT&CK Technique T1547.001 (Registry Run Keys / Startup Folder)**.

### 4.3 Reconnaissance & Lateral Movement
- Alert evidence referenced **internal IP 10.0.0.75**, though raw network telemetry was limited.
- Indicates **SMB or admin share reconnaissance** from the compromised host.

### 4.4 Command and Control
- **Meterpreter post-exploitation tool** detection confirms post-compromise remote control activity (MITRE **T1105**).

### 4.5 Account Compromise
- `DeviceLogonEvents` confirmed an **interactive session** for `avestam` on `AvestaVM` from **23:04:08 → 23:24:01** on Oct 28, 2025.

---

## 🧩 5. MITRE ATT&CK Mapping

| Tactic | Technique | Description |
|---|---|---|
| **Execution** | T1059.001 – PowerShell | Execution of PowerShell scripts with AllSigned bypass. |
| **Execution** | T1059.003 – Windows Command Shell | `cmd.exe` used for system and persistence tasks. |
| **Persistence** | T1547.001 – Registry Run Keys / Startup | Registry and Startup folder persistence artifacts. |
| **Discovery** | T1082 / T1046 | System and network share reconnaissance. |
| **Lateral Movement** | T1021.002 – SMB/Network Shares | Attempted lateral movement toward internal IP. |
| **C2 / Post-Exploitation** | T1105 – Meterpreter | Remote control channel established, then disrupted. |

---

## 🧾 6. Response Actions Taken

1. **Device isolation:** `AvestaVM` automatically contained by MDE.  
2. **Account remediation:** Disabled `avestam`, reset password, enforced MFA.  
3. **Persistence cleanup:** Removed registry and Startup artifacts.  
4. **Endpoint assurance:** Executed full scan and confirmed quarantine actions.  
5. **Network scoping:** Checked for connections to `10.0.0.75`.  
6. **Threat hunting:** Searched for same registry keys or hashes across devices—no matches found.

---

## 🧱 7. Recommendations

| Area | Recommendation |
|---|---|
| **Identity Security** | Enforce MFA; disable legacy authentication; rotate passwords regularly. |
| **Endpoint Configuration** | Enable EDR block mode; implement ASR rules; enable PowerShell Script Block Logging. |
| **Persistence Defense** | Restrict write permissions to autorun registry keys and Startup folders. |
| **Network Controls** | Restrict SMB (445/139); limit admin share access; enforce least-privilege for admins. |
| **User Awareness** | Conduct phishing and credential hygiene training. |
| **Detection Engineering** | Create custom detection rules for unsigned PowerShell and suspicious registry additions. |
| **Telemetry Retention** | Set device data collection to *Full* for all endpoints; extend log retention to 180 days+. |

---

## 📊 8. Impact Assessment

| Impact Area | Description |
|---|---|
| **Device Impacted** | `AvestaVM` (contained) |
| **User Compromised** | `avestam` |
| **Privilege Escalation** | Limited to user context; no admin escalation observed. |
| **Lateral Reach** | Attempted SMB reconnaissance toward `10.0.0.75`. |
| **Data Loss** | No confirmed exfiltration within available logs. |
| **Post-Exploitation** | Meterpreter activity detected and neutralized. |

---

## 🧮 9. Timeline Summary

| Time | Event |
|---|---|
| **22:32** | Network Share Discovery (Reconnaissance) |
| **22:32** | Process Discovery |
| **23:04** | `avestam` interactive login on `AvestaVM` |
| **23:12** | PowerShell and cmd.exe persistence actions |
| **23:13–23:20** | Registry and Startup folder persistence created |
| **23:24** | Session ended; device contained |

---

## 🔎 10. Indicators & Artifacts (Partial)

- **User:** `avestam`  
- **Host:** `AvestaVM`  
- **Internal IP:** `10.0.0.75`  
- **Processes:** `powershell.exe`, `cmd.exe`, `reg.exe`, `calc.exe`  
- **Registry Paths:**  
  - `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`  
  - `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`  
- **Startup Folders:**  
  - `%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup\...`  
  - `%AppData%\Microsoft\Windows\Start Menu\Programs\Startup\...`

---

## 🧰 11. Appendix A — KQL (Used in This Investigation)

```kusto
// 1) Alerts in scope (context)
AlertInfo
| where Timestamp between (datetime(2025-10-28 22:30) .. datetime(2025-10-30 00:00))
| project Timestamp, AlertId, Title, Severity, Category, DetectionSource
| order by Timestamp asc;
```
```kusto
// 2) Evidence tied to incident/alerts
AlertEvidence
| where Timestamp between (datetime(2025-10-27 22:30) .. datetime(2025-10-30 00:00))
| project Timestamp, DeviceName, EntityType, EvidenceRole, FileName, SHA1, ProcessCommandLine, RemoteIP, RemoteUrl, AccountUpn
| order by Timestamp asc;
```
```kusto
// 3) Processes within the confirmed session
DeviceProcessEvents
| where DeviceName contains "avesta" and AccountName contains "avesta"
| where Timestamp between (datetime(2025-10-27 22:30) .. datetime(2025-10-30 00:00))
| project Timestamp, FileName, ProcessCommandLine, InitiatingProcessFileName, AccountName
| order by Timestamp asc;
```
```kusto
// 4) Registry persistence during session
DeviceRegistryEvents
| where DeviceName contains "avesta"
| where Timestamp between (datetime(2025-10-27 22:30) .. datetime(2025-10-30 00:00))
| project Timestamp, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
| order by Timestamp asc;
```
```kusto
// 5) Network around session (best effort if logonId linking isn't available)
DeviceNetworkEvents
| where DeviceName contains "avesta"
| where Timestamp between (datetime(2025-10-27 22:30) .. datetime(2025-10-30 00:00))
| project Timestamp, InitiatingProcessFileName, RemoteIP, RemotePort, Protocol
| order by Timestamp asc;
```
```kusto
// 6) Recon/lateral tool usage heuristics
DeviceProcessEvents
| where DeviceName contains "avesta"
| where Timestamp between (datetime(2025-10-27 22:30) .. datetime(2025-10-30 00:00))
| where ProcessCommandLine has_any ("net view","net use","wmic","psexec","schtasks","winrs","nltest","Get-SmbShare","whoami")
| project Timestamp, FileName, ProcessCommandLine, InitiatingProcessFileName;
```

## 🧭 12. Appendix B — Investigation Process

### 1. Incident Review (MDE Portal)
- Opened the incident **“Hands-on keyboard attack was launched from a compromised account (Attack Disruption)”** in Microsoft Defender for Endpoint.
- Identified the following key entities:
  - **User:** `avestam`
  - **Device:** `AvestaVM`
  - **Internal IP:** `10.0.0.75`
- Reviewed tags and MITRE ATT&CK mappings indicating **Execution**, **Persistence**, and **Lateral Movement**.

### 2. Alert Enumeration
- Queried `AlertInfo` to collect all alerts from **Oct 28–30, 2025**.
- Documented alert IDs, categories, severities, and detection sources.
- Built a chronological timeline of attacker activity.

### 3. Evidence Collection
- Used `AlertEvidence` to extract related entities:
  - Files, IPs, processes, registry values, and accounts.
- Cross-referenced evidence with `DeviceProcessEvents` to confirm parent-child process chains.

### 4. Session Scoping
- Verified the **interactive session window** for the compromised user `avestam` on `AvestaVM` using `DeviceLogonEvents`.
- Defined the session timeframe: **23:04–23:24 (Oct 28, 2025)**.
- Time-boxed hunting queries within this window to ensure focus on attacker-driven activity.

### 5. Execution Reconstruction
- Queried `DeviceProcessEvents` to identify executed commands and script blocks.
- Found multiple PowerShell, CMD, and REG command-line events.
- Identified **LOLBins abuse** and script execution patterns consistent with hands-on activity.

### 6. Persistence Analysis
- Queried `DeviceRegistryEvents` for registry modifications linked to persistence.
- Observed edits in **Run** and **RunOnce** keys and artifacts in **Startup folders**.
- Confirmed persistence behavior consistent with **MITRE ATT&CK T1547.001**.

### 7. Network and Lateral Movement Review
- Examined `DeviceNetworkEvents` for evidence of outbound connections to **10.0.0.75**.
- Reviewed connection protocols and ports for possible SMB (445/139) use.
- Correlated network behavior with alert timeline to validate lateral activity attempts.

### 8. Reconnaissance Review
- Queried for recon/lateral tool usage:
  - Commands: `net view`, `net use`, `wmic`, `psexec`, `schtasks`, `nltest`, `winrs`, `Get-SmbShare`.
- Confirmed that these commands aligned with the operator’s active session.

### 9. Containment and Eradication
- Verified device containment in MDE.
- Reset and secured compromised credentials; enforced **MFA**.
- Cleaned persistence artifacts from registry and Startup folders.
- Conducted full endpoint scans and verified **tamper protection** was active.

### 10. Hunt Expansion
- Searched for the same file hashes, registry keys, and command-line patterns across the tenant.
- No additional devices showed signs of compromise or activity overlap.

### 11. Reporting and Recommendations
- Mapped activities to MITRE ATT&CK techniques and tactics.
- Compiled findings, response steps, and hardening recommendations, including:
  - Enhanced PowerShell logging
  - Enabling Attack Surface Reduction (ASR) rules
  - Strengthening identity protections
  - Network segmentation and SMB restrictions

---
## 💡 Lessons Learned

- Early containment actions significantly reduce lateral movement opportunities.  
- Consistent PowerShell logging and EDR telemetry are critical for visibility.  
- MITRE ATT&CK mapping improves clarity when communicating incident scope.  
- Proactive identity protection (MFA, conditional access) prevents recurrence.

**Next Steps:**  
Enhance monitoring baselines, automate detection rules for common persistence patterns, and expand hunting queries to cover cross-domain activity.
