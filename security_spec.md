# Security Specification — JanBazar ERP Firestore Rules

## 1. Data Invariants
1. Every document under `/users/{userId}` MUST belong strictly to `request.auth.uid == userId` with a verified Google email (`request.auth.token.email_verified == true`), or an explicitly bootstrapped admin.
2. No PII (`email`, `phone`, `address`) is stored in `/users/{userId}` or any subcollection (`aiWorkspace`, `departmentBudgets`, `workspaceNotes`).
3. Every subcollection document under `/users/{userId}` (`aiWorkspace`, `departmentBudgets`, `workspaceNotes`) MUST enforce `ownerUid == userId` (matching `request.auth.uid`), validate static schema BEFORE checking parent `/users/{userId}` existence via `exists()` (Denial-of-Wallet guard), lock immutable fields (`ownerUid`, `createdAt`) on update, and enforce `updatedAt == request.time`.
4. All single-document path IDs (`userId`, `entryId`, `deptId`, `noteId`) MUST satisfy `isValidId()` (`^[a-zA-Z0-9_\-]+$`, `1 <= size() <= 128`).
5. Every `allow list` block strictly checks `resource.data.ownerUid == request.auth.uid` (or pure-token bootstrapped admin without `get()`/`exists()` calls) to prevent unauthorized collection scraping and O(n) read-cost explosions.
6. Every `WorkspaceNote` starts with `status == 'open'`, and once `status == 'completed'` it is terminally locked against non-admin mutations (users may still delete completed notes).
7. All strings carry explicit `.size()` upper bounds, and bounded arrays (`groundingUrls.size() <= 10`) validate element types.

## 2. Adversarial "Dirty Dozen" Test Payloads (Expected: PERMISSION_DENIED)
1. **Unauthenticated read/write** to `/users/uid1` -> Denied by `isSignedIn()`.
2. **Unverified email write** (`email_verified: false`, including spoofed admin email) -> Denied by `isVerifiedUser()`.
3. **Cross-user profile read (`get`)** on `/users/victimUid` by `attackerUid` -> Denied by `isOwner(userId)`.
4. **Collection scraping (`list`)** on `/users` -> Denied (`allow list: if false`).
5. **Cross-user subcollection create** on `/users/victimUid/workspaceNotes/note1` with `ownerUid: "attackerUid"` -> Denied by `isOwner(userId)` and `data.ownerUid == userId`.
6. **Shadow field injection on create** (`extraAdminFlag: true` on `/users/uid1` or `/workspaceNotes/note1`) -> Denied by `data.keys().hasOnly(...)`.
7. **Shadow field injection on update** (mutating unlisted key on `/users/uid1/workspaceNotes/note1`) -> Denied by Action-Based `affectedKeys().hasOnly(...)`.
8. **Immutable field tampering** changing `ownerUid` or `createdAt` on `/users/uid1/aiWorkspace/item1` or `/users/uid1/workspaceNotes/note1` -> Denied by `incoming().ownerUid == existing().ownerUid` & `incoming().createdAt == existing().createdAt`.
9. **Spoofed timestamp** (`updatedAt` set to client past date instead of `request.time`) -> Denied by `incoming().updatedAt == request.time`.
10. **Oversized resource poisoning** (`content` > 1000 chars on `workspaceNotes`, `resultSummary` > 4000 chars on `aiWorkspace`, or 2KB document ID) -> Denied by `isValidId()` and `.size()` bounds.
11. **Array type poisoning** (`groundingUrls: [12345]`) -> Denied by `data.groundingUrls[0] is string`.
12. **Terminal state bypass & orphaned subcollection create** — mutating a `workspaceNotes` document whose `existing().status == 'completed'`, OR creating a note when `/users/{userId}` does not exist -> Denied by `existing().status != 'completed'` and `exists(/databases/$(database)/documents/users/$(userId))`.
