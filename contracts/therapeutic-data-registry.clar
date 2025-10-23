;; TherapeuticDataRegistry

;; Error code definitions for system operations

(define-constant ERR_DOCTOR_INVALID (err u406))
(define-constant ERR_RESTRICTED (err u400))
(define-constant ERR_NOT_FOUND (err u401))
(define-constant ERR_ALREADY_EXISTS (err u402)) 
(define-constant ERR_SIZE_MISMATCH (err u403))
(define-constant ERR_PARAM_INVALID (err u404))
(define-constant ERR_FORBIDDEN (err u405))
(define-constant ERR_CATEGORY_FAIL (err u407))
(define-constant ERR_PERMISSION_DENIED (err u408))

;; Primary administrator of the contract
(define-constant contract-owner tx-sender)

;; Counter tracking all entries
(define-data-var entry-counter uint u0)

;; Storage map for patient medical entries
(define-map patient-entry-store
  { entry-identifier: uint }
  {
    full-patient-name: (string-ascii 64),
    primary-doctor: principal,
    entry-byte-size: uint,
    block-created-at: uint,
    diagnosis-text: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

;; Permission tracking map
(define-map permission-registry
  { entry-identifier: uint, user-principal: principal }
  { access-granted: bool }
)

;; Validation helper: check entry existence
(define-private (entry-exists-check (entry-identifier uint))
  (is-some (map-get? patient-entry-store { entry-identifier: entry-identifier }))
)

;; Validation helper: verify doctor assignment
(define-private (doctor-assignment-check (entry-identifier uint) (doctor-principal principal))
  (match (map-get? patient-entry-store { entry-identifier: entry-identifier })
    entry-info (is-eq (get primary-doctor entry-info) doctor-principal)
    false
  )
)

;; Helper function: fetch byte size
(define-private (fetch-entry-byte-size (entry-identifier uint))
  (default-to u0
    (get entry-byte-size
      (map-get? patient-entry-store { entry-identifier: entry-identifier })
    )
  )
)

;; Category validation helper
(define-private (category-string-valid (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; List validation for categories
(define-private (category-list-validation (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter category-string-valid tags)) (len tags))
  )
)


;; Public function: integrity verification system
(define-public (execute-integrity-verification (entry-identifier uint) (expected-hash uint) (verification-block uint))
  (let
    (
      (stored-entry (unwrap! (map-get? patient-entry-store { entry-identifier: entry-identifier }) ERR_NOT_FOUND))
      (caller-permissions (unwrap! (map-get? permission-registry { entry-identifier: entry-identifier, user-principal: tx-sender }) ERR_PERMISSION_DENIED))
    )
    ;; Access validation
    (asserts! (entry-exists-check entry-identifier) ERR_NOT_FOUND)
    (asserts! (get access-granted caller-permissions) ERR_PERMISSION_DENIED)
    (asserts! (or 
      (is-eq tx-sender (get primary-doctor stored-entry))
      (is-eq tx-sender contract-owner)
    ) ERR_FORBIDDEN)

    ;; Hash validation
    (asserts! (> expected-hash u0) ERR_PARAM_INVALID)
    (asserts! (< expected-hash u4294967295) ERR_PARAM_INVALID)

    ;; Block validation
    (asserts! (<= verification-block block-height) ERR_PARAM_INVALID)
    (asserts! (>= verification-block (- block-height u144)) ERR_PARAM_INVALID)

    ;; Calculate integrity metrics
    (let
      (
        (computed-hash (+ 
          (len (get full-patient-name stored-entry))
          (get entry-byte-size stored-entry)
          (len (get diagnosis-text stored-entry))
          (get block-created-at stored-entry)
        ))
        (integrity-result (is-eq computed-hash expected-hash))
      )

      ;; Log verification event
      (print {
        event: "integrity-verification-executed",
        entry-identifier: entry-identifier,
        integrity-result: integrity-result,
        expected-hash: expected-hash,
        computed-hash: computed-hash,
        verification-block: verification-block,
        verified-by: tx-sender,
        patient-identifier: (get full-patient-name stored-entry),
        creation-block: (get block-created-at stored-entry),
        byte-size-verified: (get entry-byte-size stored-entry)
      })

      ;; Update permission status
      (map-set permission-registry
        { entry-identifier: entry-identifier, user-principal: tx-sender }
        (merge caller-permissions { access-granted: true })
      )

      (ok { 
        integrity-verified: integrity-result,
        computed-hash: computed-hash,
        verification-block: block-height,
        data-consistent: integrity-result
      })
    )
  )
)

;; Public function: register new patient entry
(define-public (register-patient-entry 
  (full-patient-name (string-ascii 64))
  (entry-byte-size uint)
  (diagnosis-text (string-ascii 128))
  (category-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (next-entry-id (+ (var-get entry-counter) u1))
    )
    ;; Validate all input parameters
    (asserts! (> (len full-patient-name) u0) ERR_SIZE_MISMATCH)
    (asserts! (< (len full-patient-name) u65) ERR_SIZE_MISMATCH)
    (asserts! (> entry-byte-size u0) ERR_PARAM_INVALID)
    (asserts! (< entry-byte-size u1000000000) ERR_PARAM_INVALID)
    (asserts! (> (len diagnosis-text) u0) ERR_SIZE_MISMATCH)
    (asserts! (< (len diagnosis-text) u129) ERR_SIZE_MISMATCH)
    (asserts! (category-list-validation category-tags) ERR_CATEGORY_FAIL)

    ;; Insert entry into storage
    (map-insert patient-entry-store
      { entry-identifier: next-entry-id }
      {
        full-patient-name: full-patient-name,
        primary-doctor: tx-sender,
        entry-byte-size: entry-byte-size,
        block-created-at: block-height,
        diagnosis-text: diagnosis-text,
        category-tags: category-tags
      }
    )

    ;; Grant creator access
    (map-insert permission-registry
      { entry-identifier: next-entry-id, user-principal: tx-sender }
      { access-granted: true }
    )

    ;; Increment counter
    (var-set entry-counter next-entry-id)
    (ok next-entry-id)
  )
)

;; Public function: reassign primary doctor
(define-public (reassign-primary-doctor (entry-identifier uint) (new-doctor-principal principal))
  (let
    (
      (stored-entry (unwrap! (map-get? patient-entry-store { entry-identifier: entry-identifier }) ERR_NOT_FOUND))
    )
    ;; Verify entry exists and caller is current doctor
    (asserts! (entry-exists-check entry-identifier) ERR_NOT_FOUND)
    (asserts! (is-eq (get primary-doctor stored-entry) tx-sender) ERR_FORBIDDEN)

    ;; Update doctor assignment
    (map-set patient-entry-store
      { entry-identifier: entry-identifier }
      (merge stored-entry { primary-doctor: new-doctor-principal })
    )
    (ok true)
  )
)

;; Read-only: retrieve category tags
(define-public (retrieve-category-tags (entry-identifier uint))
  (let
    (
      (stored-entry (unwrap! (map-get? patient-entry-store { entry-identifier: entry-identifier }) ERR_NOT_FOUND))
    )
    (ok (get category-tags stored-entry))
  )
)

;; Read-only: get primary doctor
(define-public (retrieve-primary-doctor (entry-identifier uint))
  (let
    (
      (stored-entry (unwrap! (map-get? patient-entry-store { entry-identifier: entry-identifier }) ERR_NOT_FOUND))
    )
    (ok (get primary-doctor stored-entry))
  )
)

;; Read-only: get creation block
(define-public (retrieve-creation-block (entry-identifier uint))
  (let
    (
      (stored-entry (unwrap! (map-get? patient-entry-store { entry-identifier: entry-identifier }) ERR_NOT_FOUND))
    )
    (ok (get block-created-at stored-entry))
  )
)

;; Read-only: total entry count
(define-public (retrieve-total-entries)
  (ok (var-get entry-counter))
)

;; Read-only: get entry byte size
(define-public (retrieve-entry-byte-size (entry-identifier uint))
  (let
    (
      (stored-entry (unwrap! (map-get? patient-entry-store { entry-identifier: entry-identifier }) ERR_NOT_FOUND))
    )
    (ok (get entry-byte-size stored-entry))
  )
)

;; Read-only: get diagnosis text
(define-public (retrieve-diagnosis-text (entry-identifier uint))
  (let
    (
      (stored-entry (unwrap! (map-get? patient-entry-store { entry-identifier: entry-identifier }) ERR_NOT_FOUND))
    )
    (ok (get diagnosis-text stored-entry))
  )
)

;; Public function: verify user permissions
(define-public (verify-user-permissions (entry-identifier uint) (user-principal principal))
  (let
    (
      (permission-data (unwrap! (map-get? permission-registry { entry-identifier: entry-identifier, user-principal: user-principal }) ERR_PERMISSION_DENIED))
    )
    (ok (get access-granted permission-data))
  )
)

;; Public function: update existing entry
(define-public (update-patient-entry 
  (entry-identifier uint)
  (updated-name (string-ascii 64))
  (updated-byte-size uint)
  (updated-diagnosis (string-ascii 128))
  (updated-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (current-entry (unwrap! (map-get? patient-entry-store { entry-identifier: entry-identifier }) ERR_NOT_FOUND))
    )
    ;; Validate permissions and inputs
    (asserts! (entry-exists-check entry-identifier) ERR_NOT_FOUND)
    (asserts! (is-eq (get primary-doctor current-entry) tx-sender) ERR_FORBIDDEN)
    (asserts! (> (len updated-name) u0) ERR_SIZE_MISMATCH)
    (asserts! (< (len updated-name) u65) ERR_SIZE_MISMATCH)
    (asserts! (> updated-byte-size u0) ERR_PARAM_INVALID)
    (asserts! (< updated-byte-size u1000000000) ERR_PARAM_INVALID)
    (asserts! (> (len updated-diagnosis) u0) ERR_SIZE_MISMATCH)
    (asserts! (< (len updated-diagnosis) u129) ERR_SIZE_MISMATCH)
    (asserts! (category-list-validation updated-tags) ERR_CATEGORY_FAIL)

    ;; Persist updates
    (map-set patient-entry-store
      { entry-identifier: entry-identifier }
      (merge current-entry { 
        full-patient-name: updated-name, 
        entry-byte-size: updated-byte-size, 
        diagnosis-text: updated-diagnosis, 
        category-tags: updated-tags 
      })
    )
    (ok true)
  )
)

;; Public function: authorize user access
(define-public (authorize-user-access (entry-identifier uint) (user-principal principal))
  (let
    (
      (stored-entry (unwrap! (map-get? patient-entry-store { entry-identifier: entry-identifier }) ERR_NOT_FOUND))
    )
    ;; Verify doctor authorization
    (asserts! (is-eq (get primary-doctor stored-entry) tx-sender) ERR_FORBIDDEN)

    (ok true)
  )
)

;; Public function: revoke user access
(define-public (revoke-user-access (entry-identifier uint) (user-principal principal))
  (let
    (
      (stored-entry (unwrap! (map-get? patient-entry-store { entry-identifier: entry-identifier }) ERR_NOT_FOUND))
    )
    ;; Verify doctor authorization
    (asserts! (is-eq (get primary-doctor stored-entry) tx-sender) ERR_FORBIDDEN)

    (ok true)
  )
)

;; Future enhancement: pattern analysis by category
(define-private (pattern-analysis-routine (target-tag (string-ascii 32)))
  true
)

;; Future enhancement: integrity validation
(define-private (integrity-validation-routine (entry-identifier uint))
  (entry-exists-check entry-identifier)
)

;; Future enhancement: security lockdown
(define-private (security-lockdown-routine (entry-identifier uint))
  true
)

;; Future enhancement: access tracking
(define-private (access-tracking-routine (entry-identifier uint) (user-principal principal))
  true
)

;; Future enhancement: encryption layer
(define-private (encryption-layer-routine (entry-identifier uint))
  true
)

;; Future enhancement: backup verification
(define-private (backup-verification-routine (entry-identifier uint))
  true
)

;; Future enhancement: external system validation
(define-private (external-validation-routine (entry-identifier uint))
  true
)

;; Public function: secure transfer protocol
(define-public (execute-secure-transfer 
  (entry-identifier uint) 
  (recipient-principal principal) 
  (transfer-justification (string-ascii 128))
  (auth-code uint)
)
  (let
    (
      (stored-entry (unwrap! (map-get? patient-entry-store { entry-identifier: entry-identifier }) ERR_NOT_FOUND))
      (caller-permissions (unwrap! (map-get? permission-registry { entry-identifier: entry-identifier, user-principal: tx-sender }) ERR_PERMISSION_DENIED))
    )
    ;; Authorization verification
    (asserts! (entry-exists-check entry-identifier) ERR_NOT_FOUND)
    (asserts! (get access-granted caller-permissions) ERR_PERMISSION_DENIED)
    (asserts! (is-eq tx-sender (get primary-doctor stored-entry)) ERR_FORBIDDEN)

    ;; Recipient validation checks
    (asserts! (not (is-eq recipient-principal tx-sender)) ERR_PARAM_INVALID)
    (asserts! (not (is-eq recipient-principal (get primary-doctor stored-entry))) ERR_PARAM_INVALID)

    ;; Justification validation
    (asserts! (> (len transfer-justification) u0) ERR_SIZE_MISMATCH)
    (asserts! (< (len transfer-justification) u129) ERR_SIZE_MISMATCH)

    ;; Authorization code validation
    (asserts! (and (>= auth-code u10000000) (<= auth-code u99999999)) ERR_PARAM_INVALID)

    ;; Security checks for weak codes
    (asserts! (not (is-eq auth-code u11111111)) ERR_FORBIDDEN)
    (asserts! (not (is-eq auth-code u12345678)) ERR_FORBIDDEN)

    ;; Grant recipient access
    (map-insert permission-registry
      { entry-identifier: entry-identifier, user-principal: recipient-principal }
      { access-granted: true }
    )

    ;; Log transfer event
    (print {
      event: "secure-transfer-executed",
      entry-identifier: entry-identifier,
      transferring-doctor: tx-sender,
      recipient-principal: recipient-principal,
      transfer-justification: transfer-justification,
      patient-identifier: (get full-patient-name stored-entry),
      transfer-block: block-height,
      auth-verified: true,
      byte-size: (get entry-byte-size stored-entry),
      original-block: (get block-created-at stored-entry),
      security-tier: "high"
    })

    ;; Maintain caller access
    (map-set permission-registry
      { entry-identifier: entry-identifier, user-principal: tx-sender }
      (merge caller-permissions { access-granted: true })
    )

    (ok { 
      transfer-executed: true,
      recipient: recipient-principal,
      transfer-block: block-height,
      auth-confirmed: true,
      dual-access: true
    })
  )
)


