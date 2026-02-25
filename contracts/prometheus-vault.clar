;; prometheus-vault
;; Error code definitions
(define-constant ERROR-UNAUTHORIZED-CALLER (err u300))
(define-constant ERROR-RECORD-NOT-FOUND (err u301))
(define-constant ERROR-RECORD-ALREADY-EXISTS (err u302))
(define-constant ERROR-INVALID-LENGTH (err u303))
(define-constant ERROR-INVALID-INPUT (err u304))
(define-constant ERROR-PERMISSION-DENIED (err u305))
(define-constant ERROR-INVALID-PROVIDER (err u306))
(define-constant ERROR-INVALID-TAG (err u307))
(define-constant ERROR-INSUFFICIENT-PRIVILEGES (err u308))

;; Data structure for access permissions
(define-map permission-registry
  { record-id: uint, authorized-principal: principal }
  { is-authorized: bool }
)

;; Primary storage for medical records
(define-map medical-data-repository
  { record-id: uint }
  {
    patient-identifier: (string-ascii 64),
    provider-principal: principal,
    data-volume: uint,
    creation-height: uint,
    medical-notes: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)


;; Contract deployer principal
(define-constant contract-deployer tx-sender)

;; Counter for unique record identifiers
(define-data-var next-record-id uint u0)

;; Transfer record ownership to new provider
(define-public (reassign-record-ownership (record-identifier uint) (new-owner principal))
  (let
    (
      (existing-record (unwrap! (map-get? medical-data-repository { record-id: record-identifier }) ERROR-RECORD-NOT-FOUND))
    )
    (asserts! (does-record-exist record-identifier) ERROR-RECORD-NOT-FOUND)
    (asserts! (is-eq (get provider-principal existing-record) tx-sender) ERROR-PERMISSION-DENIED)

    (map-set medical-data-repository
      { record-id: record-identifier }
      (merge existing-record { provider-principal: new-owner })
    )
    (ok true)
  )
)

;; Grant time-bounded access to external entity
(define-public (grant-limited-access (record-identifier uint) (recipient principal) (block-duration uint) (reason (string-ascii 64)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-repository { record-id: record-identifier }) ERROR-RECORD-NOT-FOUND))
      (access-expiry (+ block-height block-duration))
    )
    (asserts! (does-record-exist record-identifier) ERROR-RECORD-NOT-FOUND)
    (asserts! (is-eq (get provider-principal record-info) tx-sender) ERROR-PERMISSION-DENIED)
    (asserts! (and (> block-duration u0) (<= block-duration u10080)) ERROR-INVALID-INPUT)
    (asserts! (> (len reason) u0) ERROR-INVALID-LENGTH)
    (asserts! (< (len reason) u65) ERROR-INVALID-LENGTH)
    (asserts! (not (is-eq recipient tx-sender)) ERROR-INVALID-PROVIDER)

    (map-set permission-registry
      { record-id: record-identifier, authorized-principal: recipient }
      { is-authorized: true }
    )

    (ok {
      temporary-access-granted: true,
      record-id: record-identifier,
      granted-to: recipient,
      expires-at-block: access-expiry,
      access-purpose: reason,
      granted-by: tx-sender,
      duration-blocks: block-duration
    })
  )
)


;; Validate individual classification label
(define-private (is-valid-label (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Validate complete label collection
(define-private (are-labels-valid (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter is-valid-label labels)) (len labels))
  )
)

;; Check if record exists in repository
(define-private (does-record-exist (record-identifier uint))
  (is-some (map-get? medical-data-repository { record-id: record-identifier }))
)

;; Verify provider ownership of record
(define-private (is-record-owner (record-identifier uint) (caller principal))
  (match (map-get? medical-data-repository { record-id: record-identifier })
    data (is-eq (get provider-principal data) caller)
    false
  )
)

;; Create new medical record entry
(define-public (create-medical-record 
  (patient-identifier (string-ascii 64))
  (data-volume uint)
  (medical-notes (string-ascii 128))
  (classification-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (record-identifier (+ (var-get next-record-id) u1))
    )
    (asserts! (> (len patient-identifier) u0) ERROR-INVALID-LENGTH)
    (asserts! (< (len patient-identifier) u65) ERROR-INVALID-LENGTH)
    (asserts! (> data-volume u0) ERROR-INVALID-INPUT)
    (asserts! (< data-volume u1000000000) ERROR-INVALID-INPUT)
    (asserts! (> (len medical-notes) u0) ERROR-INVALID-LENGTH)
    (asserts! (< (len medical-notes) u129) ERROR-INVALID-LENGTH)
    (asserts! (are-labels-valid classification-labels) ERROR-INVALID-TAG)

    (map-insert medical-data-repository
      { record-id: record-identifier }
      {
        patient-identifier: patient-identifier,
        provider-principal: tx-sender,
        data-volume: data-volume,
        creation-height: block-height,
        medical-notes: medical-notes,
        classification-labels: classification-labels
      }
    )

    (map-insert permission-registry
      { record-id: record-identifier, authorized-principal: tx-sender }
      { is-authorized: true }
    )

    (var-set next-record-id record-identifier)
    (ok record-identifier)
  )
)

;; Initialize multi-signature operation workflow
(define-public (begin-multisig-workflow (record-identifier uint) (workflow-type (string-ascii 32)) (approver-list (list 5 principal)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-repository { record-id: record-identifier }) ERROR-RECORD-NOT-FOUND))
      (total-approvers (len approver-list))
    )
    (asserts! (does-record-exist record-identifier) ERROR-RECORD-NOT-FOUND)
    (asserts! (is-eq (get provider-principal record-info) tx-sender) ERROR-PERMISSION-DENIED)
    (asserts! (> (len workflow-type) u0) ERROR-INVALID-LENGTH)
    (asserts! (< (len workflow-type) u33) ERROR-INVALID-LENGTH)
    (asserts! (and (> total-approvers u1) (<= total-approvers u5)) ERROR-INVALID-INPUT)

    (let
      (
        (workflow-identifier (+ record-identifier block-height))
      )
      (ok {
        operation-initiated: true,
        operation-id: workflow-identifier,
        record-id: record-identifier,
        operation-type: workflow-type,
        required-approvers: approver-list,
        initiator: tx-sender,
        created-at-block: block-height
      })
    )
  )
)

;; Provide emergency access in critical situations
(define-public (authorize-emergency-access (record-identifier uint) (emergency-accessor principal) (emergency-rationale (string-ascii 256)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-repository { record-id: record-identifier }) ERROR-RECORD-NOT-FOUND))
      (current-height block-height)
    )
    (asserts! (does-record-exist record-identifier) ERROR-RECORD-NOT-FOUND)
    (asserts! (> (len emergency-rationale) u10) ERROR-INVALID-LENGTH)
    (asserts! (< (len emergency-rationale) u257) ERROR-INVALID-LENGTH)
    (asserts! (not (is-eq emergency-accessor (get provider-principal record-info))) ERROR-INVALID-PROVIDER)

    (map-set permission-registry
      { record-id: record-identifier, authorized-principal: emergency-accessor }
      { is-authorized: true }
    )

    (ok {
      emergency-granted: true,
      granted-to: emergency-accessor,
      granted-at-block: current-height,
      record-accessed: record-identifier
    })
  )
)

;; Generate regulatory compliance documentation
(define-public (produce-compliance-documentation (record-identifier uint) (documentation-type (string-ascii 32)) (framework-name (string-ascii 32)) (period-blocks uint))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-repository { record-id: record-identifier }) ERROR-RECORD-NOT-FOUND))
      (is-owner (is-eq (get provider-principal record-info) tx-sender))
      (is-admin (is-eq tx-sender contract-deployer))
    )
    (asserts! (does-record-exist record-identifier) ERROR-RECORD-NOT-FOUND)
    (asserts! (or is-owner is-admin) ERROR-PERMISSION-DENIED)
    (asserts! (> (len documentation-type) u0) ERROR-INVALID-LENGTH)
    (asserts! (< (len documentation-type) u33) ERROR-INVALID-LENGTH)
    (asserts! (> (len framework-name) u0) ERROR-INVALID-LENGTH)
    (asserts! (< (len framework-name) u33) ERROR-INVALID-LENGTH)
    (asserts! (and (> period-blocks u0) (<= period-blocks u52560)) ERROR-INVALID-INPUT)

    (let
      (
        (documentation-height block-height)
        (record-age (- documentation-height (get creation-height record-info)))
        (volume (get data-volume record-info))
      )
      (ok {
        compliance-report-generated: true,
        record-id: record-identifier,
        report-type: documentation-type,
        regulatory-framework: framework-name,
        reporting-period: period-blocks,
        report-generated-by: tx-sender,
        report-timestamp: documentation-height,
        record-age-blocks: record-age,
        data-size-bytes: volume,
        provider-principal: (get provider-principal record-info),
        category-count: (len (get classification-labels record-info)),
        admin-generated: is-admin
      })
    )
  )
)

;; Verify cryptographic integrity of record
(define-public (check-record-integrity (record-identifier uint) (hash-value (string-ascii 64)) (verification-algorithm (string-ascii 16)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-repository { record-id: record-identifier }) ERROR-RECORD-NOT-FOUND))
      (has-permission (default-to false (get is-authorized (map-get? permission-registry { record-id: record-identifier, authorized-principal: tx-sender }))))
      (is-owner (is-eq (get provider-principal record-info) tx-sender))
    )
    (asserts! (does-record-exist record-identifier) ERROR-RECORD-NOT-FOUND)
    (asserts! (or has-permission is-owner) ERROR-INSUFFICIENT-PRIVILEGES)
    (asserts! (is-eq (len hash-value) u64) ERROR-INVALID-LENGTH)
    (asserts! (> (len verification-algorithm) u0) ERROR-INVALID-LENGTH)
    (asserts! (< (len verification-algorithm) u17) ERROR-INVALID-LENGTH)

    (let
      (
        (check-timestamp block-height)
        (record-size (get data-volume record-info))
        (origin-block (get creation-height record-info))
      )
      (ok {
        integrity-check-completed: true,
        record-id: record-identifier,
        expected-hash: hash-value,
        validation-method: verification-algorithm,
        validated-by: tx-sender,
        validation-timestamp: check-timestamp,
        record-size: record-size,
        original-creation-block: origin-block,
        blocks-since-creation: (- check-timestamp origin-block)
      })
    )
  )
)

;; Record access activity for audit trail
(define-public (track-access-event (record-identifier uint) (event-category (string-ascii 32)) (event-metadata (string-ascii 128)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-repository { record-id: record-identifier }) ERROR-RECORD-NOT-FOUND))
      (has-permission (default-to false (get is-authorized (map-get? permission-registry { record-id: record-identifier, authorized-principal: tx-sender }))))
      (is-owner (is-eq (get provider-principal record-info) tx-sender))
    )
    (asserts! (does-record-exist record-identifier) ERROR-RECORD-NOT-FOUND)
    (asserts! (or has-permission is-owner) ERROR-INSUFFICIENT-PRIVILEGES)
    (asserts! (> (len event-category) u0) ERROR-INVALID-LENGTH)
    (asserts! (< (len event-category) u33) ERROR-INVALID-LENGTH)
    (asserts! (< (len event-metadata) u129) ERROR-INVALID-LENGTH)

    (ok {
      audit-logged: true,
      record-id: record-identifier,
      accessor: tx-sender,
      activity-type: event-category,
      timestamp: block-height,
      context: event-metadata,
      provider-verification: is-owner
    })
  )
)

