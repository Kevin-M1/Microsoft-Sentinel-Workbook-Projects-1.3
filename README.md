# Malicious Traffic Entering the Network — Sentinel Workbook + KQL

### 🔍 Summary
This project identifies and visualizes **malicious network traffic entering an Azure environment**.  
It uses **Azure Network Analytics** data to detect suspicious inbound connections and maps the originating IPs worldwide to reveal common attack regions and ports targeted.

---

## Overview
This repo documents exactly what I did:
- Built a **Microsoft Sentinel Workbook** to visualize **malicious inbound network traffic** detected in Azure Network Analytics.
- Wrote a **KQL** query over `AzureNetworkAnalytics_CL` to extract malicious flows and correlate them with **source geolocation**.
- Displayed results both as a **map** and a **table** to highlight the top global sources of network attacks.

---

## Screenshots
- **Workbook world map**
- <img width="1656" height="927" alt="Screenshot 2025-10-21 170553" src="https://github.com/user-attachments/assets/a4ea2eec-6ecf-4ecb-9830-819ed0da926b" />

 

- **KQL results table**
  <img width="2488" height="1135" alt="Screenshot 2025-10-21 170427" src="https://github.com/user-attachments/assets/112d8299-ded0-4ca7-ae99-e73ce6360797" />


---

## Environment
- **Platform**: Microsoft Sentinel (Azure)
- **Data Source**: `AzureNetworkAnalytics_CL`
- **Workbook**: *Malicious Traffic Entering the Network*
- **Time Range**: *Last 7 days*

---

## KQL Used
```kusto
let GeoIPDB_FULL = _GetWatchlist("geoip");
let MaliciousFlows = AzureNetworkAnalytics_CL
| where FlowType_s == "MaliciousFlow"
| order by TimeGenerated desc
| project TimeGenerated, FlowType = FlowType_s, IpAddress = SrcIP_s, DestinationIpAddress = DestIP_s, 
          DestinationPort = DestPort_d, Protocol = L7Protocol_s, NSGRuleMatched = NSGRules_s;
MaliciousFlows
| evaluate ipv4_lookup(GeoIPDB_FULL, IpAddress, network)
| project TimeGenerated, FlowType, IpAddress, DestinationIpAddress, DestinationPort, Protocol, 
          NSGRuleMatched, latitude, longitude, 
          city = cityname, country = countryname, 
          friendly_location = strcat(cityname, " (", countryname, ")")
