# Monitoring Source Matrix

## 1. Purpose

This document defines the monitoring evidence sources,
collection requirements, storage requirements and privacy
considerations for the cyber defense monitoring system.

## 2. Monitoring Sources

### 2.1 Availability Monitoring

- Source type: Availability Monitoring
- Collection method: Periodic service health checks
- Data collected:
  - Target identifier
  - Check timestamp
  - Availability status
  - Response time
  - Error message
- Collection frequency: To be finalized
- Storage: SQLite evidence database
- Authorization: Isolated lab or explicitly approved targets

### 2.2 Syslog Monitoring

- Source type: System Logs
- Collection method: Authorized log forwarding or sample log ingestion
- Data collected:
  - Timestamp
  - Host identifier
  - Log source
  - Severity
  - Event message
- Collection frequency: Event-driven
- Storage: Raw log files and normalized evidence records
- Authorization: Synthetic logs or approved log sources

### 2.3 NetFlow/IPFIX Monitoring

- Source type: Network Flow
- Collection method: Authorized flow export or sample flow ingestion
- Data collected:
  - Source IP
  - Destination IP
  - Source port
  - Destination port
  - Protocol
  - Packet count
  - Byte count
  - Flow start time
  - Flow end time
- Collection frequency: Event-driven or periodic export
- Storage: Raw flow records and normalized evidence records
- Authorization: Synthetic flow data or approved network feeds

### 2.4 Endpoint Monitoring

- Source type: Endpoint Monitoring
- Collection method: Approved endpoint agent or sample data ingestion
- Data collected:
  - Host identifier
  - Timestamp
  - CPU usage
  - Memory usage
  - Process information
  - Security events
- Collection frequency: To be finalized
- Storage: SQLite evidence database
- Authorization: Isolated lab or explicitly approved endpoints

## 3. Common Evidence Requirements

All monitoring sources should support:

- Source identification
- Observation timestamp
- Collection timestamp
- Evidence validation status
- Confidence assessment
- Evidence provenance
- Duplicate detection
- Collection error tracking
- Evidence freshness assessment

## 4. Privacy and Security

- Collect only approved information.
- Avoid collecting unnecessary personal information.
- Restrict access to raw evidence.
- Apply appropriate retention periods.
- Preserve evidence integrity using SHA-256 hashes.
- Do not collect production telemetry without authorization.

## 5. Implementation Status

| Source                  | Status          |
| ----------------------- | --------------- |
| Availability Monitoring | Not implemented |
| Syslog                  | Not implemented |
| NetFlow/IPFIX           | Not implemented |
| Endpoint Monitoring     | Not implemented |
