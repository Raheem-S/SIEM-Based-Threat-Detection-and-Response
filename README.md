# SIEM-Based Threat Detection and Response using Splunk

## Project Overview
This project focuses on the design and implementation of a **Security Information and Event Management (SIEM)** solution using **Splunk Enterprise** to detect, analyze, and investigate cyber security threats. The project combines **enterprise-scale log analysis** using the **Splunk Boss of the SOC (BOTSv2)** dataset with **live attack simulations** performed in a controlled virtual lab environment.

The primary objective of this project is to simulate a **real-world Security Operations Center (SOC)** workflow, where logs from endpoints are collected, correlated, and analyzed to identify malicious behavior, validate alerts, and understand attacker techniques.

## Objectives
- Deploy and configure Splunk as a centralized SIEM platform
- Investigate realistic enterprise attacks using BOTSv2
- Simulate common attack techniques in a lab environment
- Detect security incidents using SPL queries
- Visualize incidents and trends using Splunk dashboards
- Develop SOC-relevant skills in threat detection and investigation

## Lab Environment and Tools
The project was implemented using a virtualized lab environment to safely simulate attacks and monitoring.

- **SIEM Platform:** Splunk Enterprise  
- **Log Forwarder:** Splunk Universal Forwarder  
- **Attacker System:** Kali Linux  
- **Victim System:** Windows 10  
- **Virtualization Platform:** VMware Workstation Pro  

Windows event logs and network activity were forwarded to Splunk for centralized analysis and correlation.

## Datasets Used

### BOTSv2 (Boss of the SOC v2)
The **BOTSv2 dataset** provides a large-scale, realistic enterprise environment containing multiple attack scenarios across authentication, network, endpoint, and application logs.

**BOTSv2 was used to:**
- Practice investigation of complex, multi-stage attacks
- Analyze attacker behavior across multiple data sources
- Write and refine SPL queries for incident detection
- Understand enterprise SOC investigation timelines

Due to size and licensing constraints, raw BOTSv2 logs are not included in this repository.
### Custom Lab Logs
In addition to BOTSv2, logs were generated through live attack simulations:
- Windows Security, System, and Application logs
- Network activity resulting from attacks launched from Kali Linux

## Attack Simulations (Kali Linux → Windows 10)
Live attacks were executed in a controlled lab to validate detection logic and understand how malicious activity appears in logs.
### 1. Network Reconnaissance (Nmap)
Nmap was used to scan the target system to identify open ports and running services.
```
sudo nmap -sS -sV -p- -T4 <target-ip>
```
**Detection Focus:**
- High number of connection attempts
- Sequential port access patterns
- Indicators of reconnaissance activity
### 2. Abnormal Traffic Generation (hping3)
hping3 was used to generate high-volume traffic to simulate suspicious or DoS-like behavior.
```
hping3 -S --flood -p 80 <target-ip>
```
**Detection Focus:**
- Abnormally high packet rates
- Repeated traffic from a single source
- Network anomalies
### 3. Brute-Force Authentication (Hydra)
Hydra was used to simulate credential brute-force attacks against the target system.
```
hydra -l <username> -P /usr/share/wordlists/rockyou.txt ssh://<target-ip>
```
**Detection Focus:**
- Repeated failed login attempts
- Same source IP targeting a single account
- Windows Event ID 4625 analysis

## Dashboards Created
Custom dashboards were created in Splunk to visualize incidents and assist with investigation:
- BOTSv2 Incident Analysis Dashboard
- Scenario Dashboard – 1
- Scenario Dashboard – 2

**Dashboards provide visibility into:**
- Authentication anomalies
- Network reconnaissance activity
- Suspicious process execution
- Event trends and timelines
## Key Findings
- Successfully detected brute-force authentication attempts
- Identified reconnaissance and scanning behavior
- Observed abnormal traffic patterns indicative of attack activity
- Investigated enterprise-scale attacks using BOTSv2
- Correlated multiple log sources to validate incidents
## Skills Demonstrated
- SIEM deployment and configuration
- Log ingestion and normalization
- Event correlation and incident detection
- Splunk SPL query development
- Threat hunting and analysis
- Dashboard creation and visualization
- SOC investigation workflows

## Disclaimer
All attack simulations were performed in a controlled lab environment strictly for educational and research purposes.