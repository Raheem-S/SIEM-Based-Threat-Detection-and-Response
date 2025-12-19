# sample SPL Query
##  1. Brute-Force Authentication Attacks

**A. Windows Failed Login Brute-Force**

Detects repeated failed login attempts (Event ID 4625).
```
index=windows_logs EventCode=4625
| stats count AS failed_attempts by Account_Name, src_ip
| where failed_attempts > 5
| sort - failed_attempts
```

**B. Successful Login After Multiple Failures**

Identifies possible credential compromise.
```
index=windows_logs EventCode IN (4624,4625)
| stats 
    count(eval(EventCode=4625)) AS failed_logins,
    count(eval(EventCode=4624)) AS successful_logins
    by Account_Name, src_ip
| where failed_logins > 5 AND successful_logins > 0
```
  
## 2. Network Scanning (Nmap / Reconnaissance)

**A. Multiple Port Access from a Single Source**

Detects horizontal or vertical port scanning.
```
index=windows_logs
| stats dc(dest_port) AS unique_ports by src_ip
| where unique_ports > 10
| sort - unique_ports
```

**B. High Connection Attempts in Short Time Window**

Time-based scanning detection.
```
index=windows_logs
| bin _time span=1m
| stats count by src_ip, _time
| where count > 50
```

## 3. Denial of Service (DoS) / Traffic Flood

**A. High Packet or Event Volume from One Source**

Detects traffic floods (hping3-style behavior).
```
index=network_logs
| stats count AS packet_count by src_ip
| where packet_count > 1000
| sort - packet_count
```
  
**B. DoS Detection Using Time Binning**

Detects sustained traffic spikes.
```
index=network_logs
| bin _time span=30s
| stats count by src_ip, _time
| where count > 500
```
  
## 4. BOTSv2-Style Suspicious Activity

**A. Suspicious PowerShell Execution**

Detects encoded or malicious PowerShell usage.
```
index=botsv2 process_name="powershell.exe"
| table _time user command_line
| sort - _time
```
 
 Enhancement
Add filtering for encoded commands:
```
index=botsv2 process_name="powershell.exe" command_line="*EncodedCommand*"
```

**B. Multiple Failed Logins Across Accounts**

BOTSv2 credential spraying behavior.
```
index=botsv2 EventCode=4625
| stats dc(user) AS targeted_users by src_ip
| where targeted_users > 5
```

## 5. Combined Detection (High-Value SOC Query)

Recon + Brute-Force from Same Source
Correlates scanning and authentication failures.
```
index=windows_logs
| stats 
    dc(dest_port) AS scanned_ports,
    count(eval(EventCode=4625)) AS failed_logins
    by src_ip
| where scanned_ports > 10 AND failed_logins > 5
```

## some other query

**A. Failed Login Attempts (Windows + Linux)**
```
index=botsv2 (sourcetype=WinEventLog OR sourcetype=auth OR sourcetype=linux_secure)
(EventCode=4625 OR user="invalid user")
| eval src_ip=coalesce(src_ip, src)
| stats count AS failed_attempts by src_ip, user
| where failed_attempts > 5
| sort - failed_attempts
```
**B. Unusual Login Time (After-Hours Access)**
```
index=botsv2 (sourcetype=WinEventLog OR sourcetype=auth OR sourcetype=secure)
(EventCode=4624 OR action=success)
| eval login_hour=strftime(_time, "%H")
| where login_hour>=0 AND login_hour<=6
| stats count AS unusual_logins by user, src_ip, host, login_hour
| sort - unusual_logins
```
**C. Network Connections by Country (Geo-Based Anomaly)**
```
index=botsv2 dest_port IN (22,3389,445,80,443)
| eval src_ip=coalesce(src_ip, src)
| iplocation src_ip
| eval src_country=coalesce(Country, "Unknown")
| stats count by src_ip, src_country
| sort - count
```
Optional Geo Visualization
```
| geostats count by src_country
```
**D. Large Data Transfer / Possible Exfiltration**
```
index=botsv2 bytes>0
| eval data_mb=round(bytes/1024/1024,2)
| where data_mb > 100
| stats sum(data_mb) AS total_data_mb by src_ip, dest_ip, user
| sort - total_data_mb
```
**E.Privilege Escalation**

For Windows
```
index=botsv2 sourcetype=WinEventLog EventCode IN (4672,4673,4674,4688,4697,4732,4738)
| stats count by user, EventCode
| sort - count
```
For Linux
```
index=linux_log sourcetype=linux_audit*
| eval is_priv_escalation=if(match(command, "(?i)\b(sudo|su|passwd|useradd|visudo|usermod|chmod|chown)\b"), 1, 0)
| where is_priv_escalation=1
| stats count AS escalation_attempts by user, host
| sort - escalation_attempts
```
**F.Correlated Attack Detection**
```
index=botsv2
| eval src_ip=coalesce(src_ip, src)
| stats 
    dc(dest_port) AS scanned_ports,
    count(eval(EventCode=4625)) AS failed_logins
    by src_ip
| where scanned_ports>10 AND failed_logins>5
```