
![Remote Access Icon](images/remote_access.png)

# Threat Hunt Report: Unauthorized Remote Access Tool Installation

**Scenario Creation:** Simulated Insider Installation of AnyDesk Remote Access Software  

---

## Platforms and Technologies Leveraged

- Windows 10 / 11 Virtual Machine (Microsoft Azure)
- Endpoint Detection & Response Platform: Microsoft Defender for Endpoint
- Query Language: Kusto Query Language (KQL)
- Remote Access Tool: AnyDesk

---

## Scenario

Management suspects that employees may be installing unauthorized remote access software on corporate laptops in order to bypass monitoring controls or enable unsanctioned external access. Remote access tools such as AnyDesk are frequently abused by threat actors and insiders to maintain persistence, establish command-and-control channels, and exfiltrate data.

The objective of this threat hunt is to determine whether AnyDesk was downloaded, installed, executed, and used to establish outbound connections from a corporate-managed endpoint.

If confirmed, containment and escalation procedures will be initiated.

---

# Threat Event

## Unauthorized AnyDesk Installation and Use on Corporate Endpoint

---

## Steps the "Bad Actor" Took to Generate Logs and Indicators of Compromise

1. Downloaded AnyDesk installer from:
   https://anydesk.com

2. Executed the installer:
```

AnyDesk.exe --install

```

3. Launched the AnyDesk application.

4. Enabled unattended access (simulated persistence).

5. Established an outbound remote session.

6. Created a file on the desktop named:
```

remote-session-notes.txt

````

7. Deleted the file to simulate cleanup behavior.

---

# Tables Used to Detect Indicators of Compromise

---

## DeviceFileEvents

**Purpose:**  
Detect installer download, file creation, installation artifacts, and deletion activity.

**Documentation:**  
https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table

---

## DeviceProcessEvents

**Purpose:**  
Detect execution of AnyDesk installer and application launch activity.

**Documentation:**  
https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table

---

## DeviceNetworkEvents

**Purpose:**  
Detect outbound remote connections initiated by AnyDesk.

**Documentation:**  
https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table

---

## DeviceRegistryEvents (Advanced Detection)

**Purpose:**  
Detect registry-based persistence mechanisms created by AnyDesk installation.

**Documentation:**  
https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table

---

# Related Detection Queries

---

## 1. Detect AnyDesk Installer Download

```kql
DeviceFileEvents
| where FileName contains "anydesk"
| project Timestamp, DeviceName, InitiatingProcessAccountName, ActionType, FileName, FolderPath
| order by Timestamp desc
````

---

## 2. Detect AnyDesk Installation or Execution

```kql
DeviceProcessEvents
| where FileName contains "anydesk"
| project Timestamp, DeviceName, AccountName, ProcessCommandLine, FolderPath
| order by Timestamp desc
```

---

## 3. Detect Registry-Based Persistence

```kql
DeviceRegistryEvents
| where RegistryKey contains "AnyDesk"
| project Timestamp, DeviceName, RegistryKey, RegistryValueName, ActionType
| order by Timestamp desc
```

---

## 4. Detect Outbound Network Connections Initiated by AnyDesk

```kql
DeviceNetworkEvents
| where InitiatingProcessFileName contains "anydesk"
| project Timestamp, DeviceName, InitiatingProcessAccountName, RemoteIP, RemotePort, RemoteUrl
| order by Timestamp desc
```

---

## 5. Detect Creation and Deletion of Suspicious Notes File

```kql
DeviceFileEvents
| where FileName contains "remote-session-notes.txt"
| project Timestamp, DeviceName, ActionType, FileName, FolderPath
| order by Timestamp desc
```

---

# Chronological Event Timeline

## 1. File Download – AnyDesk Installer

* Event: AnyDesk installer downloaded to the Downloads folder.
* Action: File creation detected.
* Path: `C:\Users\<user>\Downloads\AnyDesk.exe`

---

## 2. Process Execution – AnyDesk Installation

* Event: User executed the AnyDesk installer.
* Action: Process creation detected.
* Command Line: `AnyDesk.exe --install`
* Path: `C:\Users\<user>\Downloads\AnyDesk.exe`

---

## 3. Application Launch – AnyDesk Execution

* Event: AnyDesk application launched.
* Action: Process execution detected.
* Executable Path: `C:\Program Files (x86)\AnyDesk\AnyDesk.exe`

---

## 4. Network Connection – Outbound Remote Session

* Event: AnyDesk established outbound connection to external IP.
* Action: Successful network connection detected.
* Initiating Process: `AnyDesk.exe`

---

## 5. File Creation – Remote Session Notes

* Event: User created `remote-session-notes.txt` on desktop.
* Action: File creation detected.
* Path: `C:\Users\<user>\Desktop\remote-session-notes.txt`

---

## 6. File Deletion – Cleanup Behavior

* Event: User deleted `remote-session-notes.txt`.
* Action: File deletion detected.

---

# MITRE ATT&CK Mapping

| Tactic              | Technique                                     |
| ------------------- | --------------------------------------------- |
| Initial Access      | External Remote Services                      |
| Persistence         | Boot or Logon Autostart Execution             |
| Command and Control | Application Layer Protocol                    |
| Exfiltration        | Exfiltration Over Command and Control Channel |

---

# Summary

The investigation confirmed that AnyDesk, an unauthorized remote access application, was downloaded, installed, executed, and used to establish outbound network connections from a corporate-managed endpoint.

Telemetry collected through Microsoft Defender for Endpoint showed:

* Installer download activity
* Process execution events
* Registry modifications
* Outbound network connections
* Suspicious file creation and deletion behavior

This activity represents a violation of corporate security policy and introduces risk related to unauthorized remote access and potential data exposure.

---

# Response Taken

* Endpoint isolated from network.
* AnyDesk removed.
* User account activity reviewed.
* Management notified.
* Recommendation made to implement application allowlisting controls.

---

# Created By

* Author Name: [Your Name]
* Author Contact: [Your LinkedIn URL]
* Date: [Insert Date]

---

# Validated By

* Reviewer Name:
* Reviewer Contact:
* Validation Date:

---

# Additional Notes

Remote access tools are dual-use software and frequently abused by adversaries. Ongoing monitoring for similar tools (TeamViewer, Chrome Remote Desktop, Splashtop, etc.) is recommended.

---

# Revision History

| Version | Changes       | Date          | Modified By |
| ------- | ------------- | ------------- | ----------- |
| 1.0     | Initial Draft | [Insert Date] | [Your Name] |
