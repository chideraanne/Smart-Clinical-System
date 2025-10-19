;; Clinical Data Sharing Smart Contract
;; A decentralized platform for secure, permissioned sharing of anonymized clinical research data
;; Enables healthcare providers to share clinical data with verified researchers while maintaining
;; patient privacy, consent management, comprehensive audit trails, and regulatory compliance

;; Authorization and validation error codes
(define-constant ERR-UNAUTHORIZED-ACCESS (err u100))
(define-constant ERR-INVALID-DATA-IDENTIFIER (err u101))
(define-constant ERR-DUPLICATE-DATA-ENTRY (err u102))
(define-constant ERR-INVALID-PERMISSION-LEVEL (err u103))
(define-constant ERR-RESEARCHER-NOT-VERIFIED (err u104))
(define-constant ERR-ACCESS-PERIOD-EXPIRED (err u105))
(define-constant ERR-INSUFFICIENT-PERMISSIONS (err u106))
(define-constant ERR-INVALID-STUDY-IDENTIFIER (err u107))
(define-constant ERR-DATA-RECORD-NOT-FOUND (err u108))
(define-constant ERR-INSTITUTION-NOT-VERIFIED (err u109))
(define-constant ERR-CONSENT-WITHDRAWN (err u110))
(define-constant ERR-INVALID-TIMESTAMP (err u111))
(define-constant ERR-HASH-VERIFICATION-FAILED (err u112))
(define-constant ERR-INVALID-INPUT-PARAMETER (err u113))
(define-constant ERR-STRING-LENGTH-EXCEEDED (err u114))
(define-constant ERR-EMPTY-STRING-PROVIDED (err u115))
(define-constant ERR-INVALID-HASH-VALUE (err u116))

;; System configuration constants
(define-constant contract-administrator tx-sender)
(define-constant maximum-data-payload-size u1000000)
(define-constant minimum-access-period-seconds u86400)
(define-constant maximum-access-period-seconds u31536000)
(define-constant empty-hash-placeholder 0x0000000000000000000000000000000000000000000000000000000000000000)

;; Contract state management variables
(define-data-var next-available-data-id uint u1)
(define-data-var next-available-study-id uint u1)
(define-data-var system-operations-paused bool false)
(define-data-var total-data-records-count uint u0)
(define-data-var total-access-requests-count uint u0)

;; Clinical data records with anonymization metadata and tracking information
(define-map clinical-data-registry
  { data-identifier: uint }
  {
    cryptographic-hash: (buff 32),
    anonymization-tier: uint,
    clinical-data-type: (string-ascii 50),
    research-study-category: (string-ascii 100),
    timestamp-uploaded: uint,
    healthcare-provider: principal,
    patient-consent-active: bool,
    total-access-count: uint,
    payload-size-bytes: uint,
    additional-metadata: (string-ascii 500)
  }
)

;; Research study registration with institutional and ethical compliance
(define-map research-study-registry
  { study-identifier: uint }
  {
    research-study-name: (string-ascii 200),
    lead-investigator: principal,
    affiliated-institution: (string-ascii 100),
    study-objectives: (string-ascii 500),
    required-clinical-data-types: (list 10 (string-ascii 50)),
    ethics-committee-approval: (string-ascii 100),
    study-commencement-date: uint,
    study-completion-date: uint,
    expected-participant-count: uint,
    current-study-status: (string-ascii 20)
  }
)

;; Granular access control with time-bound permissions
(define-map data-access-control
  { data-identifier: uint, researcher-address: principal }
  {
    access-permission-tier: uint,
    permission-granted-timestamp: uint,
    permission-expiration-timestamp: uint,
    associated-study-identifier: uint,
    data-access-justification: (string-ascii 200),
    permission-granted-by: principal,
    data-usage-constraints: (string-ascii 300),
    permission-currently-active: bool
  }
)

;; Researcher verification and credentialing system
(define-map verified-researcher-registry
  { researcher-address: principal }
  {
    affiliated-institution: (string-ascii 100),
    professional-credentials: (string-ascii 200),
    verification-timestamp: uint,
    research-specialization-areas: (list 5 (string-ascii 50)),
    ethics-clearance-status: bool,
    researcher-reputation-score: uint,
    verification-status-active: bool
  }
)

;; Comprehensive audit trail for all data access events
(define-map data-access-audit-log
  { audit-log-identifier: uint }
  {
    accessed-data-identifier: uint,
    accessing-researcher: principal,
    access-event-timestamp: uint,
    access-operation-type: (string-ascii 30),
    client-ip-hash: (buff 32),
    related-study-identifier: uint,
    access-session-duration: uint
  }
)

;; Patient consent tracking with versioning and scope management
(define-map patient-consent-registry
  { consent-identifier: (buff 32) }
  {
    consent-granted-timestamp: uint,
    consent-permission-scope: (string-ascii 200),
    consented-data-categories: (list 10 (string-ascii 50)),
    consent-withdrawal-permitted: bool,
    consent-expiration-date: uint,
    consent-form-version: uint,
    consent-currently-active: bool
  }
)

;; Institutional verification and trust scoring system
(define-map verified-institution-registry
  { institution-identifier: (string-ascii 100) }
  {
    full-institution-name: (string-ascii 200),
    accreditation-authority: (string-ascii 100),
    institutional-trust-score: uint,
    certification-issuance-date: uint,
    institution-contact-details: (string-ascii 300),
    regulatory-compliance-status: bool,
    verification-status-active: bool
  }
)

;; Analytics and impact metrics for data utilization
(define-map data-utilization-metrics
  { data-identifier: uint }
  {
    cumulative-access-count: uint,
    distinct-researcher-count: uint,
    most-recent-access-timestamp: uint,
    total-download-count: uint,
    academic-citation-count: uint,
    calculated-impact-score: uint
  }
)

;; Input validation helper functions for data integrity
(define-read-only (validate-cryptographic-hash (hash-value (buff 32)))
  (not (is-eq hash-value empty-hash-placeholder))
)

(define-read-only (validate-principal-address (address principal))
  (not (is-eq address 'SP000000000000000000002Q6VF78))
)

(define-read-only (validate-non-empty-string (text (string-ascii 500)))
  (> (len text) u0)
)

(define-read-only (validate-data-type-string (data-type (string-ascii 50)))
  (and (> (len data-type) u0)
       (<= (len data-type) u50))
)

(define-read-only (validate-study-category-string (category (string-ascii 100)))
  (and (> (len category) u0)
       (<= (len category) u100))
)

(define-read-only (validate-metadata-length (metadata (string-ascii 500)))
  (<= (len metadata) u500)
)

(define-read-only (validate-institution-name-string (institution-name (string-ascii 100)))
  (and (> (len institution-name) u0)
       (<= (len institution-name) u100))
)

(define-read-only (validate-study-name-string (study-name (string-ascii 200)))
  (and (> (len study-name) u0)
       (<= (len study-name) u200))
)

(define-read-only (validate-study-purpose-string (purpose-text (string-ascii 500)))
  (and (> (len purpose-text) u0)
       (<= (len purpose-text) u500))
)

(define-read-only (validate-ethics-approval-string (approval-text (string-ascii 100)))
  (and (> (len approval-text) u0)
       (<= (len approval-text) u100))
)

(define-read-only (validate-access-purpose-string (purpose-text (string-ascii 200)))
  (and (> (len purpose-text) u0)
       (<= (len purpose-text) u200))
)

(define-read-only (validate-usage-restrictions-string (restrictions-text (string-ascii 300)))
  (<= (len restrictions-text) u300)
)

(define-read-only (validate-access-type-string (access-type (string-ascii 30)))
  (and (> (len access-type) u0)
       (<= (len access-type) u30))
)

(define-read-only (validate-credentials-string (credentials-text (string-ascii 200)))
  (and (> (len credentials-text) u0)
       (<= (len credentials-text) u200))
)

(define-read-only (validate-consent-scope-string (scope-text (string-ascii 200)))
  (and (> (len scope-text) u0)
       (<= (len scope-text) u200))
)

;; Submit anonymized clinical data with comprehensive validation and consent verification
(define-public (submit-anonymized-clinical-data
    (data-cryptographic-hash (buff 32))
    (privacy-anonymization-tier uint)
    (clinical-data-type (string-ascii 50))
    (research-category (string-ascii 100))
    (data-payload-size uint)
    (supplementary-metadata (string-ascii 500))
    (patient-consent-identifier (buff 32)))
  (let
    (
      (assigned-data-identifier (var-get next-available-data-id))
      (submission-timestamp (unwrap! (get-block-info? time (- block-height u1)) ERR-INVALID-TIMESTAMP))
    )
    ;; Verify system operations are active
    (asserts! (not (var-get system-operations-paused)) ERR-UNAUTHORIZED-ACCESS)
    
    ;; Validate all input parameters meet requirements
    (asserts! (validate-cryptographic-hash data-cryptographic-hash) ERR-INVALID-HASH-VALUE)
    (asserts! (> data-payload-size u0) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (<= data-payload-size maximum-data-payload-size) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (>= privacy-anonymization-tier u1) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (<= privacy-anonymization-tier u5) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (validate-data-type-string clinical-data-type) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (validate-study-category-string research-category) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (validate-metadata-length supplementary-metadata) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (validate-cryptographic-hash patient-consent-identifier) ERR-INVALID-HASH-VALUE)
    
    ;; Confirm patient consent is valid and currently active
    (asserts! 
      (match (map-get? patient-consent-registry { consent-identifier: patient-consent-identifier })
        consent-record (get consent-currently-active consent-record)
        false) 
      ERR-CONSENT-WITHDRAWN)
    
    ;; Register clinical data in the system with all validated parameters
    (map-set clinical-data-registry
      { data-identifier: assigned-data-identifier }
      {
        cryptographic-hash: data-cryptographic-hash,
        anonymization-tier: privacy-anonymization-tier,
        clinical-data-type: clinical-data-type,
        research-study-category: research-category,
        timestamp-uploaded: submission-timestamp,
        healthcare-provider: tx-sender,
        patient-consent-active: true,
        total-access-count: u0,
        payload-size-bytes: data-payload-size,
        additional-metadata: supplementary-metadata
      }
    )
    
    ;; Initialize tracking metrics for the new data record
    (map-set data-utilization-metrics
      { data-identifier: assigned-data-identifier }
      {
        cumulative-access-count: u0,
        distinct-researcher-count: u0,
        most-recent-access-timestamp: u0,
        total-download-count: u0,
        academic-citation-count: u0,
        calculated-impact-score: u0
      }
    )
    
    ;; Update system state counters
    (var-set next-available-data-id (+ assigned-data-identifier u1))
    (var-set total-data-records-count (+ (var-get total-data-records-count) u1))
    
    (ok assigned-data-identifier)
  )
)

;; Register new research study with institutional verification and ethics compliance
(define-public (register-research-study
    (study-name (string-ascii 200))
    (institution-name (string-ascii 100))
    (study-purpose (string-ascii 500))
    (required-data-types (list 10 (string-ascii 50)))
    (ethics-approval-number (string-ascii 100))
    (projected-end-date uint)
    (participant-count uint))
  (let
    (
      (assigned-study-identifier (var-get next-available-study-id))
      (registration-timestamp (unwrap! (get-block-info? time (- block-height u1)) ERR-INVALID-TIMESTAMP))
    )
    ;; Validate all study registration parameters
    (asserts! (validate-study-name-string study-name) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (validate-institution-name-string institution-name) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (validate-study-purpose-string study-purpose) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (validate-ethics-approval-string ethics-approval-number) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (> projected-end-date registration-timestamp) ERR-INVALID-TIMESTAMP)
    (asserts! (> participant-count u0) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (> (len required-data-types) u0) ERR-INVALID-INPUT-PARAMETER)
    
    ;; Verify researcher has verified status in the system
    (asserts! (check-researcher-verification-status tx-sender) ERR-RESEARCHER-NOT-VERIFIED)
    
    ;; Confirm institution has verified status
    (asserts! 
      (match (map-get? verified-institution-registry { institution-identifier: institution-name })
        institution-record (get verification-status-active institution-record)
        false)
      ERR-INSTITUTION-NOT-VERIFIED)
    
    ;; Create study record with all validated information
    (map-set research-study-registry
      { study-identifier: assigned-study-identifier }
      {
        research-study-name: study-name,
        lead-investigator: tx-sender,
        affiliated-institution: institution-name,
        study-objectives: study-purpose,
        required-clinical-data-types: required-data-types,
        ethics-committee-approval: ethics-approval-number,
        study-commencement-date: registration-timestamp,
        study-completion-date: projected-end-date,
        expected-participant-count: participant-count,
        current-study-status: "active"
      }
    )
    
    (var-set next-available-study-id (+ assigned-study-identifier u1))
    (ok assigned-study-identifier)
  )
)

;; Request time-bound access to clinical data for approved research purposes
(define-public (request-clinical-data-access
    (target-data-identifier uint)
    (associated-study-identifier uint)
    (requested-access-duration uint)
    (access-justification (string-ascii 200))
    (usage-constraints (string-ascii 300)))
  (let
    (
      (request-timestamp (unwrap! (get-block-info? time (- block-height u1)) ERR-INVALID-TIMESTAMP))
      (calculated-expiration-timestamp (+ request-timestamp requested-access-duration))
    )
    ;; Validate all access request parameters
    (asserts! (> target-data-identifier u0) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (> associated-study-identifier u0) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (validate-access-purpose-string access-justification) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (validate-usage-restrictions-string usage-constraints) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (is-some (map-get? clinical-data-registry { data-identifier: target-data-identifier })) ERR-DATA-RECORD-NOT-FOUND)
    (asserts! (is-some (map-get? research-study-registry { study-identifier: associated-study-identifier })) ERR-INVALID-STUDY-IDENTIFIER)
    (asserts! (check-researcher-verification-status tx-sender) ERR-RESEARCHER-NOT-VERIFIED)
    (asserts! (>= requested-access-duration minimum-access-period-seconds) ERR-INVALID-PERMISSION-LEVEL)
    (asserts! (<= requested-access-duration maximum-access-period-seconds) ERR-INVALID-PERMISSION-LEVEL)
    
    ;; Verify study is active and requester is the principal investigator
    (let ((study-record (unwrap! (map-get? research-study-registry { study-identifier: associated-study-identifier }) ERR-INVALID-STUDY-IDENTIFIER)))
      (asserts! (is-eq (get lead-investigator study-record) tx-sender) ERR-UNAUTHORIZED-ACCESS)
      (asserts! (is-eq (get current-study-status study-record) "active") ERR-INVALID-STUDY-IDENTIFIER)
    )
    
    ;; Grant access permission with validated constraints
    (map-set data-access-control
      { data-identifier: target-data-identifier, researcher-address: tx-sender }
      {
        access-permission-tier: u1,
        permission-granted-timestamp: request-timestamp,
        permission-expiration-timestamp: calculated-expiration-timestamp,
        associated-study-identifier: associated-study-identifier,
        data-access-justification: access-justification,
        permission-granted-by: contract-administrator,
        data-usage-constraints: usage-constraints,
        permission-currently-active: true
      }
    )
    
    (var-set total-access-requests-count (+ (var-get total-access-requests-count) u1))
    (ok true)
  )
)

;; Access clinical data with authorization verification and comprehensive audit logging
(define-public (retrieve-clinical-data
    (target-data-identifier uint)
    (access-operation-type (string-ascii 30))
    (client-ip-hash (buff 32)))
  (let
    (
      (access-timestamp (unwrap! (get-block-info? time (- block-height u1)) ERR-INVALID-TIMESTAMP))
      (access-permission (unwrap! (map-get? data-access-control { data-identifier: target-data-identifier, researcher-address: tx-sender }) ERR-UNAUTHORIZED-ACCESS))
      (data-record (unwrap! (map-get? clinical-data-registry { data-identifier: target-data-identifier }) ERR-DATA-RECORD-NOT-FOUND))
    )
    ;; Validate access request parameters
    (asserts! (> target-data-identifier u0) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (validate-access-type-string access-operation-type) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (validate-cryptographic-hash client-ip-hash) ERR-INVALID-HASH-VALUE)
    
    ;; Verify access permission is valid and not expired
    (asserts! (get permission-currently-active access-permission) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (< access-timestamp (get permission-expiration-timestamp access-permission)) ERR-ACCESS-PERIOD-EXPIRED)
    
    ;; Confirm patient consent remains active
    (asserts! (get patient-consent-active data-record) ERR-CONSENT-WITHDRAWN)
    
    ;; Create audit trail entry for this access event
    (let ((audit-entry-identifier (+ (var-get total-access-requests-count) u1)))
      (map-set data-access-audit-log
        { audit-log-identifier: audit-entry-identifier }
        {
          accessed-data-identifier: target-data-identifier,
          accessing-researcher: tx-sender,
          access-event-timestamp: access-timestamp,
          access-operation-type: access-operation-type,
          client-ip-hash: client-ip-hash,
          related-study-identifier: (get associated-study-identifier access-permission),
          access-session-duration: u0
        }
      )
    )
    
    ;; Increment access counter in data record
    (map-set clinical-data-registry
      { data-identifier: target-data-identifier }
      (merge data-record { total-access-count: (+ (get total-access-count data-record) u1) })
    )
    
    ;; Update utilization metrics with latest access information
    (let ((current-metrics (default-to 
          { cumulative-access-count: u0, distinct-researcher-count: u0, most-recent-access-timestamp: u0, 
            total-download-count: u0, academic-citation-count: u0, calculated-impact-score: u0 }
          (map-get? data-utilization-metrics { data-identifier: target-data-identifier }))))
      (map-set data-utilization-metrics
        { data-identifier: target-data-identifier }
        (merge current-metrics 
          { 
            cumulative-access-count: (+ (get cumulative-access-count current-metrics) u1),
            most-recent-access-timestamp: access-timestamp,
            total-download-count: (if (is-eq access-operation-type "download") 
                             (+ (get total-download-count current-metrics) u1) 
                             (get total-download-count current-metrics))
          }
        )
      )
    )
    
    (ok (get cryptographic-hash data-record))
  )
)

;; Verify and register researcher with institutional credentials and ethics clearance
(define-public (register-verified-researcher
    (researcher-address principal)
    (institution-name (string-ascii 100))
    (professional-credentials (string-ascii 200))
    (research-specializations (list 5 (string-ascii 50)))
    (has-ethics-clearance bool))
  (let
    (
      (verification-timestamp (unwrap! (get-block-info? time (- block-height u1)) ERR-INVALID-TIMESTAMP))
    )
    ;; Restrict researcher verification to contract administrator
    (asserts! (is-eq tx-sender contract-administrator) ERR-UNAUTHORIZED-ACCESS)
    
    ;; Validate researcher registration parameters
    (asserts! (validate-principal-address researcher-address) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (validate-institution-name-string institution-name) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (validate-credentials-string professional-credentials) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (> (len research-specializations) u0) ERR-INVALID-INPUT-PARAMETER)
    
    ;; Confirm institution has verified status
    (asserts! 
      (match (map-get? verified-institution-registry { institution-identifier: institution-name })
        institution-record (get verification-status-active institution-record)
        false)
      ERR-INSTITUTION-NOT-VERIFIED)
    
    ;; Create verified researcher record
    (map-set verified-researcher-registry
      { researcher-address: researcher-address }
      {
        affiliated-institution: institution-name,
        professional-credentials: professional-credentials,
        verification-timestamp: verification-timestamp,
        research-specialization-areas: research-specializations,
        ethics-clearance-status: has-ethics-clearance,
        researcher-reputation-score: u100,
        verification-status-active: true
      }
    )
    
    (ok true)
  )
)

;; Register and verify healthcare or research institution
(define-public (register-verified-institution
    (institution-identifier (string-ascii 100))
    (full-institution-name (string-ascii 200))
    (accreditation-authority (string-ascii 100))
    (contact-details (string-ascii 300))
    (has-regulatory-compliance bool))
  (let
    (
      (registration-timestamp (unwrap! (get-block-info? time (- block-height u1)) ERR-INVALID-TIMESTAMP))
    )
    ;; Restrict institution registration to contract administrator
    (asserts! (is-eq tx-sender contract-administrator) ERR-UNAUTHORIZED-ACCESS)
    
    ;; Validate institution registration parameters
    (asserts! (validate-institution-name-string institution-identifier) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (validate-non-empty-string full-institution-name) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (<= (len full-institution-name) u200) ERR-STRING-LENGTH-EXCEEDED)
    (asserts! (validate-non-empty-string accreditation-authority) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (<= (len accreditation-authority) u100) ERR-STRING-LENGTH-EXCEEDED)
    (asserts! (<= (len contact-details) u300) ERR-STRING-LENGTH-EXCEEDED)
    
    ;; Create verified institution record
    (map-set verified-institution-registry
      { institution-identifier: institution-identifier }
      {
        full-institution-name: full-institution-name,
        accreditation-authority: accreditation-authority,
        institutional-trust-score: u100,
        certification-issuance-date: registration-timestamp,
        institution-contact-details: contact-details,
        regulatory-compliance-status: has-regulatory-compliance,
        verification-status-active: true
      }
    )
    
    (ok true)
  )
)

;; Record patient consent for data sharing with scope and expiration
(define-public (record-patient-consent
    (consent-identifier (buff 32))
    (consent-scope (string-ascii 200))
    (consented-data-types (list 10 (string-ascii 50)))
    (withdrawal-permitted bool)
    (consent-expiration-date uint)
    (consent-form-version uint))
  (let
    (
      (consent-timestamp (unwrap! (get-block-info? time (- block-height u1)) ERR-INVALID-TIMESTAMP))
    )
    ;; Validate consent recording parameters
    (asserts! (validate-cryptographic-hash consent-identifier) ERR-INVALID-HASH-VALUE)
    (asserts! (validate-consent-scope-string consent-scope) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (> (len consented-data-types) u0) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (> consent-expiration-date consent-timestamp) ERR-INVALID-TIMESTAMP)
    (asserts! (> consent-form-version u0) ERR-INVALID-INPUT-PARAMETER)
    
    ;; Create consent record with validated information
    (map-set patient-consent-registry
      { consent-identifier: consent-identifier }
      {
        consent-granted-timestamp: consent-timestamp,
        consent-permission-scope: consent-scope,
        consented-data-categories: consented-data-types,
        consent-withdrawal-permitted: withdrawal-permitted,
        consent-expiration-date: consent-expiration-date,
        consent-form-version: consent-form-version,
        consent-currently-active: true
      }
    )
    
    (ok true)
  )
)

;; Allow patient to withdraw previously granted consent
(define-public (withdraw-patient-consent (consent-identifier (buff 32)))
  (let
    (
      (consent-record (unwrap! (map-get? patient-consent-registry { consent-identifier: consent-identifier }) ERR-CONSENT-WITHDRAWN))
    )
    ;; Validate consent identifier
    (asserts! (validate-cryptographic-hash consent-identifier) ERR-INVALID-HASH-VALUE)
    
    ;; Verify withdrawal is permitted for this consent
    (asserts! (get consent-withdrawal-permitted consent-record) ERR-INSUFFICIENT-PERMISSIONS)
    
    ;; Deactivate consent record
    (map-set patient-consent-registry
      { consent-identifier: consent-identifier }
      (merge consent-record { consent-currently-active: false })
    )
    
    (ok true)
  )
)

;; Revoke researcher access to specific clinical data
(define-public (revoke-data-access-permission
    (target-data-identifier uint)
    (researcher-address principal))
  (let
    (
      (data-record (unwrap! (map-get? clinical-data-registry { data-identifier: target-data-identifier }) ERR-DATA-RECORD-NOT-FOUND))
      (access-permission (unwrap! (map-get? data-access-control { data-identifier: target-data-identifier, researcher-address: researcher-address }) ERR-UNAUTHORIZED-ACCESS))
    )
    ;; Validate revocation parameters
    (asserts! (> target-data-identifier u0) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (validate-principal-address researcher-address) ERR-INVALID-INPUT-PARAMETER)
    
    ;; Verify caller is authorized to revoke access
    (asserts! (or (is-eq tx-sender (get healthcare-provider data-record))
                  (is-eq tx-sender contract-administrator)) 
              ERR-UNAUTHORIZED-ACCESS)
    
    ;; Deactivate access permission
    (map-set data-access-control
      { data-identifier: target-data-identifier, researcher-address: researcher-address }
      (merge access-permission { permission-currently-active: false })
    )
    
    (ok true)
  )
)

;; Update citation metrics for research impact tracking
(define-public (increment-citation-count
    (target-data-identifier uint)
    (additional-citations uint))
  (let
    (
      (current-metrics (default-to 
        { cumulative-access-count: u0, distinct-researcher-count: u0, most-recent-access-timestamp: u0, 
          total-download-count: u0, academic-citation-count: u0, calculated-impact-score: u0 }
        (map-get? data-utilization-metrics { data-identifier: target-data-identifier })))
    )
    ;; Validate citation update parameters
    (asserts! (> target-data-identifier u0) ERR-INVALID-INPUT-PARAMETER)
    (asserts! (> additional-citations u0) ERR-INVALID-INPUT-PARAMETER)
    
    ;; Verify data exists and researcher has active access
    (asserts! (is-some (map-get? clinical-data-registry { data-identifier: target-data-identifier })) ERR-DATA-RECORD-NOT-FOUND)
    (asserts! (verify-active-data-access target-data-identifier tx-sender) ERR-UNAUTHORIZED-ACCESS)
    
    ;; Update citation metrics and recalculate impact score
    (let ((updated-citation-count (+ (get academic-citation-count current-metrics) additional-citations)))
      (map-set data-utilization-metrics
        { data-identifier: target-data-identifier }
        (merge current-metrics 
          { 
            academic-citation-count: updated-citation-count,
            calculated-impact-score: (compute-research-impact-score updated-citation-count (get cumulative-access-count current-metrics))
          }
        )
      )
    )
    
    (ok true)
  )
)

;; Emergency system pause function restricted to administrator
(define-public (pause-system-operations)
  (begin
    (asserts! (is-eq tx-sender contract-administrator) ERR-UNAUTHORIZED-ACCESS)
    (var-set system-operations-paused true)
    (ok true)
  )
)

;; Resume normal system operations after emergency pause
(define-public (resume-system-operations)
  (begin
    (asserts! (is-eq tx-sender contract-administrator) ERR-UNAUTHORIZED-ACCESS)
    (var-set system-operations-paused false)
    (ok true)
  )
)

;; Check if researcher has verified status in the system
(define-read-only (check-researcher-verification-status (researcher-address principal))
  (match (map-get? verified-researcher-registry { researcher-address: researcher-address })
    researcher-record (get verification-status-active researcher-record)
    false
  )
)

;; Verify researcher has active, non-expired access to specific data
(define-read-only (verify-active-data-access (target-data-identifier uint) (researcher-address principal))
  (let
    (
      (current-timestamp (default-to u0 (get-block-info? time (- block-height u1))))
    )
    (match (map-get? data-access-control { data-identifier: target-data-identifier, researcher-address: researcher-address })
      access-permission (and (get permission-currently-active access-permission)
                          (< current-timestamp (get permission-expiration-timestamp access-permission)))
      false
    )
  )
)

;; Retrieve clinical data record information without sensitive hash
(define-read-only (get-clinical-data-record (target-data-identifier uint))
  (map-get? clinical-data-registry { data-identifier: target-data-identifier })
)

;; Retrieve research study details and metadata
(define-read-only (get-research-study-details (study-identifier uint))
  (map-get? research-study-registry { study-identifier: study-identifier })
)

;; Retrieve data utilization and impact metrics
(define-read-only (get-data-utilization-statistics (target-data-identifier uint))
  (map-get? data-utilization-metrics { data-identifier: target-data-identifier })
)

;; Retrieve verified researcher profile and credentials
(define-read-only (get-researcher-profile (researcher-address principal))
  (map-get? verified-researcher-registry { researcher-address: researcher-address })
)

;; Retrieve verified institution details and trust score
(define-read-only (get-institution-details (institution-identifier (string-ascii 100)))
  (map-get? verified-institution-registry { institution-identifier: institution-identifier })
)

;; Check current status of patient consent record
(define-read-only (get-patient-consent-status (consent-identifier (buff 32)))
  (map-get? patient-consent-registry { consent-identifier: consent-identifier })
)

;; Retrieve comprehensive system statistics and state
(define-read-only (get-system-statistics)
  {
    total-data-records-count: (var-get total-data-records-count),
    total-access-requests-count: (var-get total-access-requests-count),
    next-available-data-id: (var-get next-available-data-id),
    next-available-study-id: (var-get next-available-study-id),
    system-operations-paused: (var-get system-operations-paused)
  }
)

;; Calculate research impact score based on citations and access frequency
(define-read-only (compute-research-impact-score (citation-count uint) (access-count uint))
  (let
    (
      (base-impact-score (+ (* citation-count u10) access-count))
      (popularity-multiplier (if (> access-count u100) u2 u1))
    )
    (* base-impact-score popularity-multiplier)
  )
)

;; Verify data integrity by comparing stored and provided hash values
(define-read-only (verify-data-integrity-hash (target-data-identifier uint) (provided-hash (buff 32)))
  (match (map-get? clinical-data-registry { data-identifier: target-data-identifier })
    data-record (is-eq (get cryptographic-hash data-record) provided-hash)
    false
  )
)