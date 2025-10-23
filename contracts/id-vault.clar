;; IDVault - Blockchain National ID Vault
;; A single-contract identity registry with admin/issuer roles.
;; No cross-contract calls. Clean, minimal, auditable.

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Constants: error codes and status codes
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
(define-constant ERR_UNAUTHORIZED u100)
(define-constant ERR_PAUSED u101)
(define-constant ERR_ALREADY_EXISTS u102)
(define-constant ERR_NOT_FOUND u103)
(define-constant ERR_INVALID_INPUT u104)
(define-constant ERR_INVALID_STATUS u105)
(define-constant ERR_ADMIN_NOT_SET u106)

;; Correction request statuses
(define-constant STATUS_OPEN u0)
(define-constant STATUS_ACCEPTED u1)
(define-constant STATUS_REJECTED u2)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Data variables
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Admin is bootstrapped via `init-admin`; before that it's none.
(define-data-var admin (optional principal) none)

;; Global pause switch for state-changing operations
(define-data-var paused bool false)

;; Monotonic counter for correction requests
(define-data-var next-request-id uint u0)

;; Simple monotonic time surrogate (tick) for stamping events
(define-data-var tick uint u0)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Maps
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Authorized issuers
(define-map issuers { who: principal } { allowed: bool })

;; Citizens indexed by numeric national-id
(define-map citizens
  { id: uint }
  {
    owner: principal,
    name: (string-utf8 64),
    dob: uint,
    active: bool,
    issued-at: uint,
    updated-at: uint
  }
)

;; Correction requests indexed by request id
(define-map corrections
  { rid: uint }
  {
    id: uint,
    requester: principal,
    field: (string-utf8 32),
    note: (string-utf8 128),
    status: uint,
    created-at: uint,
    resolved-by: (optional principal),
    resolved-at: (optional uint)
  }
)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Helpers (read-only)
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
(define-read-only (get-admin)
  (var-get admin)
)

(define-read-only (get-paused)
  (var-get paused)
)

(define-read-only (is-issuer (who principal))
  (match (map-get? issuers { who: who })
    issuer (get allowed issuer)
    false
  )
)

(define-read-only (get-citizen (id uint))
  (map-get? citizens { id: id })
)

(define-read-only (get-correction (rid uint))
  (map-get? corrections { rid: rid })
)

(define-read-only (get-correction-count)
  (var-get next-request-id)
)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Private helper predicates
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
(define-private (admin-set?)
  (is-some (var-get admin))
)

(define-private (sender-is-admin?)
  (match (var-get admin)
    a (is-eq tx-sender a)
    false
  )
)

(define-private (not-paused?)
  (not (var-get paused))
)

(define-private (non-empty-name? (s (string-utf8 64)))
  (> (len s) u0)
)

(define-private (valid-field? (f (string-utf8 32)))
  (or (is-eq f u"name") (is-eq f u"dob"))
)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Admin and Issuer management
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Bootstrap admin exactly once. Anyone can call this while admin is none.
(define-public (init-admin (new-admin principal))
  (if (admin-set?)
      (err ERR_UNAUTHORIZED)
      (begin
        (var-set admin (some new-admin))
        (ok true)
      )
  )
)

;; Change admin. Only current admin may call after bootstrap.
(define-public (set-admin (new-admin principal))
  (if (not (admin-set?))
      (err ERR_ADMIN_NOT_SET)
      (if (not (sender-is-admin?))
          (err ERR_UNAUTHORIZED)
          (begin
            (var-set admin (some new-admin))
            (ok true)
          )
      )
  )
)

;; Pause/unpause state-changing ops
(define-public (set-paused (value bool))
  (if (not (sender-is-admin?))
      (err ERR_UNAUTHORIZED)
      (begin
        (var-set paused value)
        (ok value)
      )
  )
)

;; Allow an issuer
(define-public (add-issuer (who principal))
  (if (not (sender-is-admin?))
      (err ERR_UNAUTHORIZED)
      (begin
        (map-set issuers { who: who } { allowed: true })
        (ok true)
      )
  )
)

;; Remove an issuer
(define-public (remove-issuer (who principal))
  (if (not (sender-is-admin?))
      (err ERR_UNAUTHORIZED)
      (begin
        (map-delete issuers { who: who })
        (ok true)
      )
  )
)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Citizen lifecycle (issuer-only)
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
(define-public (register-citizen (id uint) (owner principal) (name (string-utf8 64)) (dob uint))
  (if (var-get paused)
      (err ERR_PAUSED)
      (if (not (is-issuer tx-sender))
          (err ERR_UNAUTHORIZED)
          (if (not (non-empty-name? name))
              (err ERR_INVALID_INPUT)
              (match (map-get? citizens { id: id })
                existing (err ERR_ALREADY_EXISTS)
                (let ((t (+ (var-get tick) u1)))
                  (begin
                    (var-set tick t)
                    (map-set citizens { id: id }
                      {
                        owner: owner,
                        name: name,
                        dob: dob,
                        active: true,
                        issued-at: t,
                        updated-at: t
                      }
                    )
                    (ok true)
                  )
                )
              )
          )
      )
  )
)

(define-public (update-name (id uint) (new-name (string-utf8 64)))
  (if (var-get paused)
      (err ERR_PAUSED)
      (if (not (is-issuer tx-sender))
          (err ERR_UNAUTHORIZED)
          (if (not (non-empty-name? new-name))
              (err ERR_INVALID_INPUT)
              (match (map-get? citizens { id: id })
                citizen
                  (let ((t (+ (var-get tick) u1)))
                    (begin
                      (var-set tick t)
                      (map-set citizens { id: id }
                        {
                          owner: (get owner citizen),
                          name: new-name,
                          dob: (get dob citizen),
                          active: (get active citizen),
                          issued-at: (get issued-at citizen),
                          updated-at: t
                        }
                      )
                      (ok true)
                    )
                  )
                (err ERR_NOT_FOUND)
              )
          )
      )
  )
)

(define-public (update-dob (id uint) (new-dob uint))
  (if (var-get paused)
      (err ERR_PAUSED)
      (if (not (is-issuer tx-sender))
          (err ERR_UNAUTHORIZED)
          (match (map-get? citizens { id: id })
            citizen
              (let ((t (+ (var-get tick) u1)))
                (begin
                  (var-set tick t)
                  (map-set citizens { id: id }
                    {
                      owner: (get owner citizen),
                      name: (get name citizen),
                      dob: new-dob,
                      active: (get active citizen),
                      issued-at: (get issued-at citizen),
                      updated-at: t
                    }
                  )
                  (ok true)
                )
              )
            (err ERR_NOT_FOUND)
          )
      )
  )
)

(define-public (revoke-citizen (id uint))
  (if (var-get paused)
      (err ERR_PAUSED)
      (if (not (is-issuer tx-sender))
          (err ERR_UNAUTHORIZED)
          (match (map-get? citizens { id: id })
            citizen
              (let ((t (+ (var-get tick) u1)))
                (begin
                  (var-set tick t)
                  (map-set citizens { id: id }
                    {
                      owner: (get owner citizen),
                      name: (get name citizen),
                      dob: (get dob citizen),
                      active: false,
                      issued-at: (get issued-at citizen),
                      updated-at: t
                    }
                  )
                  (ok true)
                )
              )
            (err ERR_NOT_FOUND)
          )
      )
  )
)

(define-public (restore-citizen (id uint))
  (if (var-get paused)
      (err ERR_PAUSED)
      (if (not (is-issuer tx-sender))
          (err ERR_UNAUTHORIZED)
          (match (map-get? citizens { id: id })
            citizen
              (let ((t (+ (var-get tick) u1)))
                (begin
                  (var-set tick t)
                  (map-set citizens { id: id }
                    {
                      owner: (get owner citizen),
                      name: (get name citizen),
                      dob: (get dob citizen),
                      active: true,
                      issued-at: (get issued-at citizen),
                      updated-at: t
                    }
                  )
                  (ok true)
                )
              )
            (err ERR_NOT_FOUND)
          )
      )
  )
)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Correction requests (public open, issuer/admin resolve)
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
(define-public (request-correction (id uint) (field (string-utf8 32)) (note (string-utf8 128)))
  (if (var-get paused)
      (err ERR_PAUSED)
      (if (not (valid-field? field))
          (err ERR_INVALID_INPUT)
          (match (map-get? citizens { id: id })
            c
              (let (
                    (rid (var-get next-request-id))
                    (t  (+ (var-get tick) u1))
                  )
                (begin
                  (var-set next-request-id (+ rid u1))
                  (var-set tick t)
                  (map-set corrections { rid: rid }
                    {
                      id: id,
                      requester: tx-sender,
                      field: field,
                      note: note,
                      status: STATUS_OPEN,
                      created-at: t,
                      resolved-by: none,
                      resolved-at: none
                    }
                  )
                  (ok rid)
                )
              )
            (err ERR_NOT_FOUND)
          )
      )
  )
)

(define-public (resolve-correction (rid uint) (status uint))
  (if (var-get paused)
      (err ERR_PAUSED)
      (if (and (not (sender-is-admin?)) (not (is-issuer tx-sender)))
          (err ERR_UNAUTHORIZED)
          (if (and (not (is-eq status STATUS_ACCEPTED)) (not (is-eq status STATUS_REJECTED)))
              (err ERR_INVALID_STATUS)
              (match (map-get? corrections { rid: rid })
                req
                  (if (not (is-eq (get status req) STATUS_OPEN))
                      (err ERR_INVALID_STATUS)
                      (let ((t (+ (var-get tick) u1)))
                        (begin
                          (var-set tick t)
                          (map-set corrections { rid: rid }
                            {
                              id: (get id req),
                              requester: (get requester req),
                              field: (get field req),
                              note: (get note req),
                              status: status,
                              created-at: (get created-at req),
                              resolved-by: (some tx-sender),
                              resolved-at: (some t)
                            }
                          )
                          (ok true)
                        )
                      )
                  )
                (err ERR_NOT_FOUND)
              )
          )
      )
  )
)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Verification helpers (read-only)
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
(define-read-only (is-active (id uint))
  (match (map-get? citizens { id: id })
    c (get active c)
    false
  )
)

(define-read-only (verify (id uint) (owner principal))
  (match (map-get? citizens { id: id })
    c (and (get active c) (is-eq (get owner c) owner))
    false
  )
)
