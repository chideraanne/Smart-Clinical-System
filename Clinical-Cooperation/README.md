# Clinical Data Sharing Smart Contract

## Overview

A decentralized platform built on the Stacks blockchain for secure, permissioned sharing of anonymized clinical research data. This smart contract enables healthcare providers to share clinical data with verified researchers while maintaining patient privacy, consent management, comprehensive audit trails, and regulatory compliance.

## Key Features

### Core Functionality
- Secure submission and storage of anonymized clinical data with cryptographic hash verification
- Time-bound, granular access control for verified researchers
- Research study registration with institutional verification
- Patient consent tracking with scope management and withdrawal capabilities
- Comprehensive audit logging for all data access events
- Institution and researcher verification system
- Data utilization metrics and research impact tracking

### Security & Privacy
- Anonymization tier classification (levels 1-5)
- Cryptographic hash verification for data integrity
- Patient consent validation before data submission and access
- IP address hashing for privacy-preserving audit trails
- Time-limited access permissions with expiration
- Multi-level authorization checks

## Architecture

### Data Structures

**Clinical Data Registry**
- Stores anonymized clinical data metadata
- Tracks cryptographic hash, anonymization tier, data type, and research category
- Maintains upload timestamp, provider information, and consent status
- Records access count and payload size

**Research Study Registry**
- Manages registered research studies
- Includes study details, lead investigator, affiliated institution
- Tracks ethics approval, study dates, and participant count
- Maintains study status (active/inactive)

**Data Access Control**
- Implements granular permission management
- Time-bound access with expiration timestamps
- Links access to specific research studies
- Includes justification and usage constraints

**Researcher Registry**
- Verifies researcher credentials and institutional affiliation
- Tracks specialization areas and ethics clearance
- Maintains reputation scores
- Enables/disables researcher access

**Institution Registry**
- Verifies healthcare and research institutions
- Tracks accreditation authority and trust scores
- Maintains regulatory compliance status
- Stores contact details

**Patient Consent Registry**
- Records consent with scope and data category specifications
- Supports consent expiration and versioning
- Enables consent withdrawal
- Tracks consent form versions

**Access Audit Log**
- Comprehensive logging of all data access events
- Records researcher, timestamp, operation type
- Links access to research studies
- Hashes client IP addresses for privacy

**Utilization Metrics**
- Tracks cumulative access count and unique researcher count
- Records download count and citation count
- Calculates research impact scores
- Maintains most recent access timestamp

## Public Functions

### Data Submission
**submit-anonymized-clinical-data**
```clarity
(submit-anonymized-clinical-data 
  (data-cryptographic-hash (buff 32))
  (privacy-anonymization-tier uint)
  (clinical-data-type (string-ascii 50))
  (research-category (string-ascii 100))
  (data-payload-size uint)
  (supplementary-metadata (string-ascii 500))
  (patient-consent-identifier (buff 32)))
```
Submits new anonymized clinical data to the platform with consent verification.

### Research Study Management
**register-research-study**
```clarity
(register-research-study 
  (study-name (string-ascii 200))
  (institution-name (string-ascii 100))
  (study-purpose (string-ascii 500))
  (required-data-types (list 10 (string-ascii 50)))
  (ethics-approval-number (string-ascii 100))
  (projected-end-date uint)
  (participant-count uint))
```
Registers a new research study with institutional and ethics verification.

### Access Management
**request-clinical-data-access**
```clarity
(request-clinical-data-access 
  (target-data-identifier uint)
  (associated-study-identifier uint)
  (requested-access-duration uint)
  (access-justification (string-ascii 200))
  (usage-constraints (string-ascii 300)))
```
Requests time-bound access to specific clinical data for approved research.

**retrieve-clinical-data**
```clarity
(retrieve-clinical-data 
  (target-data-identifier uint)
  (access-operation-type (string-ascii 30))
  (client-ip-hash (buff 32)))
```
Retrieves clinical data with authorization verification and audit logging.

**revoke-data-access-permission**
```clarity
(revoke-data-access-permission 
  (target-data-identifier uint)
  (researcher-address principal))
```
Revokes researcher access to specific clinical data.

### Verification & Registration
**register-verified-researcher**
```clarity
(register-verified-researcher 
  (researcher-address principal)
  (institution-name (string-ascii 100))
  (professional-credentials (string-ascii 200))
  (research-specializations (list 5 (string-ascii 50)))
  (has-ethics-clearance bool))
```
Registers and verifies a researcher (administrator only).

**register-verified-institution**
```clarity
(register-verified-institution 
  (institution-identifier (string-ascii 100))
  (full-institution-name (string-ascii 200))
  (accreditation-authority (string-ascii 100))
  (contact-details (string-ascii 300))
  (has-regulatory-compliance bool))
```
Registers and verifies a healthcare or research institution (administrator only).

### Consent Management
**record-patient-consent**
```clarity
(record-patient-consent 
  (consent-identifier (buff 32))
  (consent-scope (string-ascii 200))
  (consented-data-types (list 10 (string-ascii 50)))
  (withdrawal-permitted bool)
  (consent-expiration-date uint)
  (consent-form-version uint))
```
Records patient consent for data sharing with scope and expiration.

**withdraw-patient-consent**
```clarity
(withdraw-patient-consent (consent-identifier (buff 32)))
```
Allows patients to withdraw previously granted consent.

### Impact Tracking
**increment-citation-count**
```clarity
(increment-citation-count 
  (target-data-identifier uint)
  (additional-citations uint))
```
Updates citation metrics for research impact tracking.

### System Administration
**pause-system-operations**
Pauses all system operations (administrator only).

**resume-system-operations**
Resumes normal system operations (administrator only).

## Read-Only Functions

- **check-researcher-verification-status**: Checks if a researcher has verified status
- **verify-active-data-access**: Verifies researcher has active, non-expired access
- **get-clinical-data-record**: Retrieves clinical data record information
- **get-research-study-details**: Retrieves research study details
- **get-data-utilization-statistics**: Retrieves utilization and impact metrics
- **get-researcher-profile**: Retrieves researcher profile and credentials
- **get-institution-details**: Retrieves institution details and trust score
- **get-patient-consent-status**: Checks current status of consent record
- **get-system-statistics**: Retrieves comprehensive system statistics
- **compute-research-impact-score**: Calculates research impact score
- **verify-data-integrity-hash**: Verifies data integrity by hash comparison

## Error Codes

- **ERR-UNAUTHORIZED-ACCESS (u100)**: Caller lacks required permissions
- **ERR-INVALID-DATA-IDENTIFIER (u101)**: Invalid or non-existent data ID
- **ERR-DUPLICATE-DATA-ENTRY (u102)**: Data already exists in registry
- **ERR-INVALID-PERMISSION-LEVEL (u103)**: Permission level out of valid range
- **ERR-RESEARCHER-NOT-VERIFIED (u104)**: Researcher lacks verification status
- **ERR-ACCESS-PERIOD-EXPIRED (u105)**: Access permission has expired
- **ERR-INSUFFICIENT-PERMISSIONS (u106)**: Insufficient permissions for operation
- **ERR-INVALID-STUDY-IDENTIFIER (u107)**: Invalid or non-existent study ID
- **ERR-DATA-RECORD-NOT-FOUND (u108)**: Requested data record does not exist
- **ERR-INSTITUTION-NOT-VERIFIED (u109)**: Institution lacks verification status
- **ERR-CONSENT-WITHDRAWN (u110)**: Patient consent has been withdrawn
- **ERR-INVALID-TIMESTAMP (u111)**: Invalid timestamp value
- **ERR-HASH-VERIFICATION-FAILED (u112)**: Cryptographic hash verification failed
- **ERR-INVALID-INPUT-PARAMETER (u113)**: One or more input parameters invalid
- **ERR-STRING-LENGTH-EXCEEDED (u114)**: String input exceeds maximum length
- **ERR-EMPTY-STRING-PROVIDED (u115)**: Required string parameter is empty
- **ERR-INVALID-HASH-VALUE (u116)**: Hash value is invalid or empty

## Configuration Constants

- **Maximum Data Payload Size**: 1,000,000 bytes
- **Minimum Access Period**: 86,400 seconds (24 hours)
- **Maximum Access Period**: 31,536,000 seconds (365 days)
- **Anonymization Tiers**: 1-5 (higher = more anonymized)

## Usage Workflow

### For Healthcare Providers
1. Record patient consent with appropriate scope and data categories
2. Submit anonymized clinical data with consent identifier
3. Monitor data access through audit logs
4. Revoke access if consent is withdrawn or other concerns arise

### For Researchers
1. Obtain verification through administrator with credentials and institution
2. Register research study with ethics approval
3. Request access to relevant clinical data with justification
4. Retrieve data for analysis within permitted timeframe
5. Update citation counts when publishing research

### For Administrators
1. Verify and register institutions with accreditation details
2. Verify and register researchers with credential validation
3. Monitor system statistics and audit logs
4. Pause/resume operations during maintenance or emergencies

## Security Considerations

- All data submissions require valid patient consent
- Access permissions are time-bound and automatically expire
- Comprehensive audit trail for regulatory compliance
- Multi-layer verification (researcher, institution, ethics)
- Cryptographic hash verification ensures data integrity
- IP addresses are hashed before storage for privacy
- Administrator privileges required for critical operations

## Compliance Features

- Patient consent management with withdrawal support
- Comprehensive audit logging of all access events
- Ethics committee approval tracking
- Institutional verification and accreditation
- Data anonymization tier classification
- Usage constraint enforcement
- Research study registration and validation

## Impact Tracking

The contract calculates research impact scores based on:
- Citation count (weighted 10x)
- Access frequency
- Popularity multiplier for high-access datasets

Impact Score = (Citations * 10 + Access Count) * Popularity Multiplier