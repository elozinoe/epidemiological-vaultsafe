;; epidemiological-vaultsafe

;; Error code definitions for transaction responses
(define-constant ERR_REGISTRY_MISSING (err u401))
(define-constant ERR_REGISTRY_DUPLICATE (err u402))
(define-constant ERR_BOUNDARY_EXCEEDED (err u403))
(define-constant ERR_VOLUME_REJECTED (err u404))
(define-constant ERR_FORBIDDEN_ACTION (err u405))
(define-constant ERR_CREDENTIAL_MISMATCH (err u406))
(define-constant ERR_LABEL_MALFORMED (err u407))
(define-constant ERR_CLEARANCE_INSUFFICIENT (err u408))
(define-constant ERR_GUARDIAN_REQUIRED (err u400))

;; Aggregate tracking variables for protocol metrics
(define-data-var registry-aggregate uint u0)

;; System governance principal configuration
(define-constant protocol-guardian tx-sender)

;; Primary storage map for patient vault entries
(define-map vault-entries
  { entry-key: uint }
  {
    patient-code: (string-ascii 64),
    custodian-principal: principal,
    content-volume: uint,
    genesis-height: uint,
    clinical-notes: (string-ascii 128),
    metadata-labels: (list 10 (string-ascii 32))
  }
)

;; Permission matrix for vault entry visibility control
(define-map visibility-grants
  { entry-key: uint, observer-principal: principal }
  { granted-flag: bool }
)

;; Validation function for individual metadata label structure
(define-private (label-structure-check (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Validation function for complete label array integrity
(define-private (label-collection-validator (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter label-structure-check labels)) (len labels))
  )
)


;; Utility function to confirm vault entry presence
(define-private (entry-present-validator (entry-key uint))
  (is-some (map-get? vault-entries { entry-key: entry-key }))
)

;; Utility function to verify custodian ownership rights
(define-private (custodian-verification (entry-key uint) (custodian-principal principal))
  (match (map-get? vault-entries { entry-key: entry-key })
    vault-data (is-eq (get custodian-principal vault-data) custodian-principal)
    false
  )
)

;; Utility function to extract volume metric from vault entry
(define-private (extract-volume-metric (entry-key uint))
  (default-to u0
    (get content-volume
      (map-get? vault-entries { entry-key: entry-key })
    )
  )
)

;; Helper function for batch security audit with anomaly detection
(define-private (audit-vault-security 
  (entry-key uint) 
  (audit-state { inspected-count: uint, anomaly-count: uint, volume-threshold: uint, scan-limit: uint })
)
  (if (> entry-key (get scan-limit audit-state))
    audit-state
    (let
      (
        (vault-data (map-get? vault-entries { entry-key: entry-key }))
      )
      (match vault-data
        found-vault
        (let
          (
            (volume-metric (get content-volume found-vault))
            (genesis-time (get genesis-height found-vault))
            (anomaly-detected (or 
              (> volume-metric (get volume-threshold audit-state))
              (< genesis-time (- block-height u1000))
              (< (len (get patient-code found-vault)) u5)
            ))
          )
          { 
            inspected-count: (+ (get inspected-count audit-state) u1),
            anomaly-count: (if anomaly-detected 
              (+ (get anomaly-count audit-state) u1)
              (get anomaly-count audit-state)),
            volume-threshold: (get volume-threshold audit-state),
            scan-limit: (get scan-limit audit-state)
          }
        )
        { 
          inspected-count: (+ (get inspected-count audit-state) u1),
          anomaly-count: (+ (get anomaly-count audit-state) u1),
          volume-threshold: (get volume-threshold audit-state),
          scan-limit: (get scan-limit audit-state)
        }
      )
    )
  )
)

;; Multi-layer authentication function for sensitive vault operations
(define-public (authenticate-vault-operation 
  (entry-key uint)
  (auth-token uint)
  (projected-volume-range uint)
)
  (let
    (
      (vault-data (unwrap! (map-get? vault-entries { entry-key: entry-key }) ERR_REGISTRY_MISSING))
      (active-volume (get content-volume vault-data))
      (vault-custodian (get custodian-principal vault-data))
      (genesis-timestamp (get genesis-height vault-data))
      (verification-hash (+ entry-key active-volume block-height))
    )
    (asserts! (entry-present-validator entry-key) ERR_REGISTRY_MISSING)
    (asserts! (is-eq vault-custodian tx-sender) ERR_FORBIDDEN_ACTION)

    (asserts! (> auth-token u0) ERR_BOUNDARY_EXCEEDED)
    (asserts! (< auth-token u999999) ERR_BOUNDARY_EXCEEDED)
    (asserts! (> projected-volume-range u0) ERR_VOLUME_REJECTED)

    (asserts! 
      (and 
        (>= active-volume (- projected-volume-range u1000))
        (<= active-volume (+ projected-volume-range u1000))
      ) 
      ERR_VOLUME_REJECTED
    )

    (asserts! (> block-height genesis-timestamp) ERR_BOUNDARY_EXCEEDED)

    (asserts! 
      (is-eq 
        (mod auth-token u1000) 
        (mod verification-hash u1000)
      ) 
      ERR_CREDENTIAL_MISMATCH
    )

    (map-set visibility-grants
      { entry-key: entry-key, observer-principal: tx-sender }
      { granted-flag: true }
    )

    (ok { 
      authenticated: true, 
      verification-hash: verification-hash, 
      auth-timestamp: block-height 
    })
  )
)


;; Public function to establish new vault entry with full metadata
(define-public (establish-vault-entry 
  (patient-code (string-ascii 64))
  (content-volume uint)
  (clinical-notes (string-ascii 128))
  (metadata-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (fresh-entry-key (+ (var-get registry-aggregate) u1))
    )
    (asserts! (> (len patient-code) u0) ERR_BOUNDARY_EXCEEDED)
    (asserts! (< (len patient-code) u65) ERR_BOUNDARY_EXCEEDED)
    (asserts! (> content-volume u0) ERR_VOLUME_REJECTED)
    (asserts! (< content-volume u1000000000) ERR_VOLUME_REJECTED)
    (asserts! (> (len clinical-notes) u0) ERR_BOUNDARY_EXCEEDED)
    (asserts! (< (len clinical-notes) u129) ERR_BOUNDARY_EXCEEDED)
    (asserts! (label-collection-validator metadata-labels) ERR_LABEL_MALFORMED)

    (map-insert vault-entries
      { entry-key: fresh-entry-key }
      {
        patient-code: patient-code,
        custodian-principal: tx-sender,
        content-volume: content-volume,
        genesis-height: block-height,
        clinical-notes: clinical-notes,
        metadata-labels: metadata-labels
      }
    )

    (map-insert visibility-grants
      { entry-key: fresh-entry-key, observer-principal: tx-sender }
      { granted-flag: true }
    )

    (var-set registry-aggregate fresh-entry-key)
    (ok fresh-entry-key)
  )
)

;; Public function to modify existing vault entry attributes
(define-public (modify-vault-attributes 
  (entry-key uint)
  (updated-patient-code (string-ascii 64))
  (updated-content-volume uint)
  (updated-clinical-notes (string-ascii 128))
  (updated-metadata-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (current-vault-data (unwrap! (map-get? vault-entries { entry-key: entry-key }) ERR_REGISTRY_MISSING))
    )
    (asserts! (entry-present-validator entry-key) ERR_REGISTRY_MISSING)
    (asserts! (is-eq (get custodian-principal current-vault-data) tx-sender) ERR_FORBIDDEN_ACTION)
    (asserts! (> (len updated-patient-code) u0) ERR_BOUNDARY_EXCEEDED)
    (asserts! (< (len updated-patient-code) u65) ERR_BOUNDARY_EXCEEDED)
    (asserts! (> updated-content-volume u0) ERR_VOLUME_REJECTED)
    (asserts! (< updated-content-volume u1000000000) ERR_VOLUME_REJECTED)
    (asserts! (> (len updated-clinical-notes) u0) ERR_BOUNDARY_EXCEEDED)
    (asserts! (< (len updated-clinical-notes) u129) ERR_BOUNDARY_EXCEEDED)
    (asserts! (label-collection-validator updated-metadata-labels) ERR_LABEL_MALFORMED)

    (map-set vault-entries
      { entry-key: entry-key }
      (merge current-vault-data { 
        patient-code: updated-patient-code, 
        content-volume: updated-content-volume, 
        clinical-notes: updated-clinical-notes, 
        metadata-labels: updated-metadata-labels 
      })
    )
    (ok true)
  )
)

;; Public function to reassign custodian authority over vault entry
(define-public (reassign-custodian-authority (entry-key uint) (successor-principal principal))
  (let
    (
      (active-vault-data (unwrap! (map-get? vault-entries { entry-key: entry-key }) ERR_REGISTRY_MISSING))
    )
    (asserts! (entry-present-validator entry-key) ERR_REGISTRY_MISSING)
    (asserts! (is-eq (get custodian-principal active-vault-data) tx-sender) ERR_FORBIDDEN_ACTION)

    (map-set vault-entries
      { entry-key: entry-key }
      (merge active-vault-data { custodian-principal: successor-principal })
    )
    (ok true)
  )
)

;; Advanced function for temporal and hierarchical permission assignment
(define-public (configure-temporal-permissions 
  (entry-key uint)
  (recipient-principal principal)
  (duration-blocks uint)
  (clearance-tier uint)
)
  (let
    (
      (vault-data (unwrap! (map-get? vault-entries { entry-key: entry-key }) ERR_REGISTRY_MISSING))
      (active-custodian (get custodian-principal vault-data))
      (expiry-height (+ block-height duration-blocks))
    )
    (asserts! (entry-present-validator entry-key) ERR_REGISTRY_MISSING)
    (asserts! (or 
      (is-eq tx-sender active-custodian) 
      (is-eq tx-sender protocol-guardian)
    ) ERR_FORBIDDEN_ACTION)

    (asserts! (> duration-blocks u0) ERR_BOUNDARY_EXCEEDED)
    (asserts! (<= duration-blocks u1440) ERR_BOUNDARY_EXCEEDED)
    (asserts! (and (>= clearance-tier u1) (<= clearance-tier u3)) ERR_CLEARANCE_INSUFFICIENT)

    (asserts! (not (is-eq recipient-principal tx-sender)) ERR_CREDENTIAL_MISMATCH)

    (let
      (
        (read-clearance (>= clearance-tier u1))
        (write-clearance (>= clearance-tier u2))
        (admin-clearance (>= clearance-tier u3))
      )

      (if admin-clearance
        (asserts! (is-eq tx-sender protocol-guardian) ERR_GUARDIAN_REQUIRED)
        true
      )

      (map-set visibility-grants
        { entry-key: entry-key, observer-principal: recipient-principal }
        { granted-flag: read-clearance }
      )

      (let
        (
          (grant-metadata {
            issuer-principal: tx-sender,
            issued-height: block-height,
            expiry-height: expiry-height,
            clearance-tier: clearance-tier,
            vault-volume: (get content-volume vault-data)
          })
        )

        (let
          (
            (volume-threshold (if (is-eq clearance-tier u3) 
              u1000000000
              (if (is-eq clearance-tier u2)
                u100000
                u10000
              )
            ))
            (active-volume (get content-volume vault-data))
          )

          (asserts! (<= active-volume volume-threshold) ERR_VOLUME_REJECTED)

          (asserts! (> expiry-height block-height) ERR_BOUNDARY_EXCEEDED)

          (let
            (
              (risk-metric (+ 
                (* clearance-tier u10)
                (if (> duration-blocks u720) u50 u0)
                (if (> active-volume u50000) u30 u0)
              ))
            )

            (asserts! (< risk-metric u150) ERR_CLEARANCE_INSUFFICIENT)

            (ok { 
              permission-active: true,
              recipient-principal: recipient-principal,
              clearance-tier: clearance-tier,
              duration-blocks: duration-blocks,
              expiry-height: expiry-height,
              risk-metric: risk-metric,
              issued-height: block-height,
              issuer-principal: tx-sender
            })
          )
        )
      )
    )
  )
)


