# Security Specification — Bengal Arena

## 1. Data Invariants
1. **Currency Integrity**: Every registration MUST have `currency == "BDT"` and integer `entryFeeBdt` between `100` and `50000`.
2. **Payment Method Integrity**: `paymentMethod` MUST be strictly `"bkash"` or `"nagad"`.
3. **Bangladeshi Mobile Validation**: `contactPhone`, `senderNumber`, `sendMoneyTarget`, `bkashNumber`, and `nagadNumber` MUST match `^01[3-9][0-9]{8}$`.
4. **Transaction ID Validation**: `trxId` MUST be uppercase alphanumeric, 6–16 characters (`^[A-Z0-9]{6,16}$`).
5. **Identity Integrity**: On `create`, `ownerId` MUST match `request.auth.uid`, `ownerEmail` MUST match `request.auth.token.email`, and `request.auth.token.email_verified == true`.
6. **Workflow State Integrity**: New registrations MUST start with `status == "pending_verification"`, `reviewerNote == ""`, and `reviewedBy == ""`. Only verified admins can transition status to `"verified"` or `"rejected"`.
7. **PII Isolation**: Registration documents contain `ownerEmail`, `contactPhone`, `senderNumber`, and `trxId`. Both `get` and `list` are strictly restricted to the owning user (`resource.data.ownerId == request.auth.uid`) or verified admins (`isAdmin()`).
8. **Terminal State Lock**: Once a registration reaches `"verified"`, the owner cannot edit payment fields or delete it; only an admin can override.
9. **Payment Config Access**: `paymentConfig/default` is publicly readable (`get`) so prospective players can inspect Send Money numbers; writes are strictly admin-only.

## 2. The Dirty Dozen Payloads (Expected: `PERMISSION_DENIED`)
1. **Self-Verified Create**: Registration create with `status: "verified"`.
2. **Identity Spoofing**: Registration create with `ownerId: "victim-uid"` != `request.auth.uid`.
3. **Unverified Email Admin Spoof**: Request with `email: "sajalkantideb5@gmail.com"` and `email_verified: false`.
4. **Foreign Currency Tampering**: Registration create with `currency: "USD"`.
5. **Negative Entry Fee**: Registration create with `entryFeeBdt: -500`.
6. **Invalid Payment Provider**: Registration create with `paymentMethod: "stripe"`.
7. **Shadow Field Injection**: Registration create containing extra field `isAdmin: true` or `paid: true`.
8. **Value Poisoning on TrxID**: Update `trxId` to a 500-char string or lowercase/symbols.
9. **Owner Self-Approval**: Owner updates `status` from `"pending_verification"` to `"verified"`.
10. **PII Blanket Read**: Non-owner authenticated user reads another player's registration (`get` or unscoped `list`).
11. **Post-Verification Tampering**: Owner tries to change `trxId` after status is `"verified"`.
12. **Client Timestamp Forgery**: Registration create with forged `createdAt` != `request.time`.

## 3. Role Mapping
- **Anonymous**: `get` on `/paymentConfig/default` only.
- **Verified Signed-In Player**: `create` own registrations, `get`/`list` strictly where `ownerId == request.auth.uid`, `update` payment resubmission fields on own unverified registrations, `delete` own pending registration.
- **Verified Admin (`sajalkantideb5@gmail.com` with `email_verified == true` or doc in `/admins/{uid}`)**: Full read/review/update/delete on `/registrations` and write on `/paymentConfig/{configId}`.
