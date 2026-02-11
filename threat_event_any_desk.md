# Official Cyber Range Project

<img width="400" src="https://upload.wikimedia.org/wikipedia/commons/8/8b/Remote_access_icon.png" alt="Remote Access Icon"/>

# Threat Hunt Report: Unauthorized Remote Access Tool Installation

- Scenario Creation: Simulated Insider Installation of AnyDesk Remote Access Software

---

## Platforms and Languages Leveraged
- Windows 10 / 11 Virtual Machine (Microsoft Azure)
- Endpoint Detection & Response Platform: Microsoft Defender for Endpoint
- Kusto Query Language (KQL)
- AnyDesk Remote Access Software

---

## Scenario

Management has raised concerns that employees may be installing unauthorized remote access software on corporate endpoints to bypass security controls or enable unsanctioned external access. Remote access tools such as AnyDesk are frequently abused by threat actors and insiders for persistence, data exfiltration, and command-and-control operations.

The objective of this threat hunt is to determine whether AnyDesk was downloaded, installed, executed, and used to establish outbound connections from a corporate-managed endpoint.

If confirmed, appropriate containment and notification procedures will be initiated.

---

## Threat Event (Unauthorized Remote Access Software)

**Unauthorized AnyDesk Installation and Use on Corporate Endpoint**

---

## Steps the "Bad Actor" Took to Create Logs and Indicators of Compromise

1. Downloaded AnyDesk installer from:
   https://anydesk.com

2. Executed the installer:
