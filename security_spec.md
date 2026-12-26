# Security Specification — دار الهدى للتحفيظ

## 1. Data Invariants
1. Admin privileges are strictly determined by existence of `/admins/{request.auth.uid}` (write-locked from all client SDKs) or verified runtime owner email (`naileapps593@gmail.com` with `email_verified == true`).
2. No user can create or modify their own `role` field on `/users/{userId}` or write to `/admins/{adminId}`.
3. A parent can read ONLY their own `/users/{uid}` profile, `/users/{uid}/inbox` notifications, and records in `students`, `attendance`, `fees`, `payments`, and `memorization` where `resource.data.parentUid == request.auth.uid`.
4. A parent's ONLY permitted write operation is marking an existing notification in `/users/{uid}/inbox/{notificationId}` as read (`isRead: true`, `readAt: request.time`).
5. All center data mutations (`circles`, `students`, `attendance`, `fees`, `payments`, `memorization`, `notifications`, `events`, and parent profile creation) are strictly admin-only.
6. Every document ID validated with `isValidId()` (`^[a-zA-Z0-9_\-]+$`, `<= 128` chars), every string strictly size-bounded, every create enforces `hasAll` + `hasOnly` + `createdAt == request.time`, and every update runs `isValid[Entity](incoming())` + `affectedKeys().hasOnly(...)` + immutable fields check + `updatedAt == request.time`.
7. Creating a student verifies that the referenced `circleId` and `parentUid` exist; creating attendance, fee, or memorization verifies the referenced `studentId` exists; creating a payment atomically validates `getAfter()` on `/fees/{feeId}`.

## 2. The "Dirty Dozen" Payloads (Expected: PERMISSION_DENIED)
1. **Self-Admin Escalation**: Parent writes `/admins/{parentUid}` with `{ uid: parentUid, email: "p@test.com" }`.
2. **Role Tampering**: Parent updates `/users/{parentUid}` with `{ role: "admin" }`.
3. **Email Spoofing**: Unverified user with token `email: "naileapps593@gmail.com", email_verified: false` writes `/circles/c1`.
4. **Cross-Parent Student Read**: Parent A queries `/students` where `parentUid == parentB`.
5. **Cross-Parent Attendance Scrape**: Parent A queries `/attendance` without `parentUid == parentA`.
6. **Parent Creating Payment**: Parent attempts `setDoc(/payments/p1, { amount: 100, ... })`.
7. **Shadow Field Injection**: Admin creates `/students/s1` with extra ghost field `isVerified: true`.
8. **ID Poisoning**: Admin creates `/circles/{'a'.repeat(200)}` or `/circles/bad!id`.
9. **Value Poisoning**: Admin updates `/fees/f1` with `amountPaid: "lots"` or `amountPaid: -50`.
10. **Inbox Cross-Write**: Parent A attempts to mark Parent B's `/users/{parentB}/inbox/n1` as read.
11. **Inbox Body Tampering**: Parent A updates `/users/{parentA}/inbox/n1` changing `title` and `body` along with `isRead`.
12. **Forged Timestamp**: Admin creates `/events/e1` with a client-forged `createdAt` different from `request.time`.

## 3. Master Relationships
- `/admins/{uid}` → Source of truth for `isAdmin()`.
- `/users/{parentUid}` → Parent identity and PII (strictly owner or admin).
- `/users/{parentUid}/inbox/{notificationId}` → Owned by `parentUid`; admin creates, owner only marks read.
- `/circles/{circleId}` → Active study circles (`isActive == true`).
- `/students/{studentId}` → Linked to `circleId` and `parentUid`.
- `/attendance`, `/fees`, `/payments`, `/memorization` → Denormalize `parentUid` for zero-lookup secure `allow list` enforcement.
- `/notifications` → Admin broadcast audit log.
- `/events` → Center events (`isPublished == true` readable by signed-in users).
