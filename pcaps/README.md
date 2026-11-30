# pcaps

Put packet captures here (`*.pcap`, `*.pcapng`) for the `suricata` compose profile. They are not
committed: download them from their sources and keep the source and licence in `pcaps/SOURCES.md`.

Good starting points:
- malware-traffic-analysis.net (exercises and malware traffic; password-protected archives);
- the Stratosphere Laboratory datasets (CTU-13, CTU-Malware-Capture);
- public ICS captures (Modbus, S7comm, EtherNet/IP, DNP3) for the OT preset.

Suricata writes `runs/suricata/eve.json`; a scenario step with `file: ../runs/suricata/eve.json`
sends those records to a receiver.
