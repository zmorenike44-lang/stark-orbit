;; StarkOrbit - Zero-Knowledge Identity Verification System
;; A privacy-preserving identity verification platform using cryptographic proofs

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-invalid-proof (err u103))
(define-constant err-unauthorized (err u104))
(define-constant err-invalid-threshold (err u105))

;; Data Variables
(define-data-var contract-active bool true)
(define-data-var min-reputation-threshold uint u100)
(define-data-var proof-validity-period uint u144) ;; ~24 hours in blocks

;; Data Maps
;; Store identity commitments and verification status
(define-map identities
  { user: principal }
  {
    commitment-hash: (buff 32),
    reputation-score: uint,
    verified: bool,
    last-updated: uint,
    proof-count: uint
  }
)

;; Store merkle tree roots for credential verification
(define-map credential-trees
  { tree-id: uint }
  {
    root-hash: (buff 32),
    creator: principal,
    created-at: uint,
    active: bool
  }
)

;; Store proof verification records
(define-map proof-records
  { proof-id: uint }
  {
    user: principal,
    proof-hash: (buff 32),
    verified: bool,
    timestamp: uint,
    proof-type: (string-ascii 32)
  }
)

;; Track authorized oracles for feeding data
(define-map authorized-oracles
  { oracle: principal }
  { active: bool }
)

;; Counter for generating unique IDs
(define-data-var next-tree-id uint u1)
(define-data-var next-proof-id uint u1)

;; Public Functions

;; Register a new identity with commitment
(define-public (register-identity (commitment-hash (buff 32)))
  (let
    (
      (user tx-sender)
      (current-block block-height)
    )
    (asserts! (var-get contract-active) err-unauthorized)
    (asserts! (is-none (map-get? identities { user: user })) err-already-exists)
    
    (ok (map-set identities
      { user: user }
      {
        commitment-hash: commitment-hash,
        reputation-score: u0,
        verified: false,
        last-updated: current-block,
        proof-count: u0
      }
    ))
  )
)

;; Submit a zero-knowledge proof for verification
(define-public (submit-proof (proof-hash (buff 32)) (proof-type (string-ascii 32)) (claimed-value uint))
  (let
    (
      (user tx-sender)
      (proof-id (var-get next-proof-id))
      (current-block block-height)
      (user-identity (unwrap! (map-get? identities { user: user }) err-not-found))
    )
    (asserts! (var-get contract-active) err-unauthorized)
    
    ;; Store proof record
    (map-set proof-records
      { proof-id: proof-id }
      {
        user: user,
        proof-hash: proof-hash,
        verified: false,
        timestamp: current-block,
        proof-type: proof-type
      }
    )
    
    ;; Update proof counter
    (var-set next-proof-id (+ proof-id u1))
    
    ;; Update user's proof count
    (map-set identities
      { user: user }
      (merge user-identity { proof-count: (+ (get proof-count user-identity) u1) })
    )
    
    (ok proof-id)
  )
)

;; Verify a submitted proof (called by authorized oracles)
(define-public (verify-proof (proof-id uint) (is-valid bool) (reputation-boost uint))
  (let
    (
      (oracle tx-sender)
      (proof-record (unwrap! (map-get? proof-records { proof-id: proof-id }) err-not-found))
      (user (get user proof-record))
      (user-identity (unwrap! (map-get? identities { user: user }) err-not-found))
      (oracle-auth (unwrap! (map-get? authorized-oracles { oracle: oracle }) err-unauthorized))
    )
    (asserts! (var-get contract-active) err-unauthorized)
    (asserts! (get active oracle-auth) err-unauthorized)
    (asserts! (not (get verified proof-record)) err-already-exists)
    
    ;; Update proof verification status
    (map-set proof-records
      { proof-id: proof-id }
      (merge proof-record { verified: is-valid })
    )
    
    ;; If proof is valid, update user reputation
    (if is-valid
      (map-set identities
        { user: user }
        (merge user-identity 
          { 
            reputation-score: (+ (get reputation-score user-identity) reputation-boost),
            verified: true,
            last-updated: block-height
          }
        )
      )
      true
    )
    
    (ok is-valid)
  )
)

;; Create a new credential merkle tree
(define-public (create-credential-tree (root-hash (buff 32)))
  (let
    (
      (tree-id (var-get next-tree-id))
      (creator tx-sender)
    )
    (asserts! (var-get contract-active) err-unauthorized)
    
    (map-set credential-trees
      { tree-id: tree-id }
      {
        root-hash: root-hash,
        creator: creator,
        created-at: block-height,
        active: true
      }
    )
    
    (var-set next-tree-id (+ tree-id u1))
    (ok tree-id)
  )
)

;; Batch verify multiple proofs in a single transaction
(define-public (batch-verify-proofs (proof-ids (list 10 uint)) (validities (list 10 bool)) (boosts (list 10 uint)))
  (let
    (
      (oracle tx-sender)
      (oracle-auth (unwrap! (map-get? authorized-oracles { oracle: oracle }) err-unauthorized))
    )
    (asserts! (var-get contract-active) err-unauthorized)
    (asserts! (get active oracle-auth) err-unauthorized)
    (asserts! (is-eq (len proof-ids) (len validities)) err-invalid-proof)
    (asserts! (is-eq (len proof-ids) (len boosts)) err-invalid-proof)
    
    (ok (map batch-verify-single proof-ids validities boosts))
  )
)

;; Admin Functions

;; Add authorized oracle
(define-public (add-oracle (oracle principal))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (ok (map-set authorized-oracles { oracle: oracle } { active: true }))
  )
)

;; Remove oracle authorization
(define-public (remove-oracle (oracle principal))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (ok (map-set authorized-oracles { oracle: oracle } { active: false }))
  )
)

;; Update minimum reputation threshold
(define-public (set-min-reputation (threshold uint))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (> threshold u0) err-invalid-threshold)
    (ok (var-set min-reputation-threshold threshold))
  )
)

;; Emergency pause/unpause contract
(define-public (toggle-contract-status)
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (ok (var-set contract-active (not (var-get contract-active))))
  )
)

;; Read-only Functions

;; Get user identity information
(define-read-only (get-identity (user principal))
  (map-get? identities { user: user })
)

;; Get proof record
(define-read-only (get-proof-record (proof-id uint))
  (map-get? proof-records { proof-id: proof-id })
)

;; Get credential tree information
(define-read-only (get-credential-tree (tree-id uint))
  (map-get? credential-trees { tree-id: tree-id })
)

;; Check if user meets minimum reputation threshold
(define-read-only (meets-reputation-threshold (user principal))
  (match (map-get? identities { user: user })
    user-identity (>= (get reputation-score user-identity) (var-get min-reputation-threshold))
    false
  )
)

;; Check if oracle is authorized
(define-read-only (is-authorized-oracle (oracle principal))
  (match (map-get? authorized-oracles { oracle: oracle })
    oracle-data (get active oracle-data)
    false
  )
)

;; Get contract status
(define-read-only (get-contract-status)
  {
    active: (var-get contract-active),
    min-reputation: (var-get min-reputation-threshold),
    proof-validity-period: (var-get proof-validity-period),
    next-tree-id: (var-get next-tree-id),
    next-proof-id: (var-get next-proof-id)
  }
)

;; Verify user's reputation score without revealing details
(define-read-only (verify-reputation-range (user principal) (min-score uint) (max-score uint))
  (match (map-get? identities { user: user })
    user-identity 
      (let ((score (get reputation-score user-identity)))
        (and (>= score min-score) (<= score max-score))
      )
    false
  )
)

;; Private Functions

;; Helper function for batch verification
(define-private (batch-verify-single (proof-id uint) (is-valid bool) (boost uint))
  (match (map-get? proof-records { proof-id: proof-id })
    proof-record
      (let
        (
          (user (get user proof-record))
          (user-identity (unwrap-panic (map-get? identities { user: user })))
        )
        (if (and (not (get verified proof-record)) is-valid)
          (begin
            (map-set proof-records
              { proof-id: proof-id }
              (merge proof-record { verified: true })
            )
            (map-set identities
              { user: user }
              (merge user-identity 
                { 
                  reputation-score: (+ (get reputation-score user-identity) boost),
                  verified: true,
                  last-updated: block-height
                }
              )
            )
            true
          )
          false
        )
      )
    false
  )
)