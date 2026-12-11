# Related Work

Snort uses configurable detection rules to identify suspicious traffic and can support intrusion prevention [5]. Our detector follows a simpler approach by counting TCP SYN packets within specific time windows. This makes our rules easier to understand, but limits the types of attacks we can identify.

Suricata supports intrusion detection, intrusion prevention, network security monitoring and offline packet capture analysis [7]. Its EVE output records security events in JSON [7]. Our project also produces structured JSON and CSV files, but our implementation focuses on three SYN detection rules rather than a full security monitoring platform.

Wireshark provides protocol dissection, display filters and detailed packet inspection [3]. We use it to validate our packet counts, TCP flags and alert timestamps. Scapy provides the capture reading utilities used by our Python program [4]. We reviewed these tools to explain how our prototype fits within existing network security approaches. We did not benchmark our detector against Snort or Suricata.
