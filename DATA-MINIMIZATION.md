# Data Minimization Review

**December 3, 2026.** City of Hats has completed an internal review of what its servers, and the outside companies it uses, can see and keep about a person. The review set one target for what the service keeps. The last server change went live on December 3, 2026, and the maintainers consider the target reached.

This record states what changed, what is still kept and for how long, and where the limits are. It describes the deployed service. It is separate from the two cryptographic modules published in this repository and from the September security review recorded in [SECURITY-PROGRESS.md](SECURITY-PROGRESS.md).

City of Hats maintainers carried out the review and the checks, with AI assistance. **It has not been independently verified.**

## The Target

What City of Hats keeps about a person:

| Kept | How long | Why |
|------|----------|-----|
| Account creation date | While the account exists | Running the account |
| Date of the last connection | While the account has an active session; the day, not the time | Running the account |
| Payment records | As Canadian tax law requires | Legal obligation |
| Open reports, and the public content they concern | Until the report is closed | Acting on reports |

Everything else the service handles is working data: it exists only while the service needs it and is deleted afterwards. The periods are listed under [What Is Still Held, and for How Long](#what-is-still-held-and-for-how-long).

## Outcome of the 49 Findings

The review began on November 23, 2026 and recorded 49 findings (by our own rating: 4 critical, 18 high, 22 medium, 5 low).

| Outcome | Findings |
|---------|---------:|
| Resolved | 38 |
| Partly resolved; work continues | 1 |
| Closed with a stated remaining limit, accepted by the maintainers | 4 |
| Deferred: they concern Live Topics, which is currently switched off | 3 |
| Reviewed and left unchanged by decision | 3 |
| **Total** | **49** |

A finding is resolved when the maintainers have deployed the change and checked it for the stated scope. The accepted limits and the unchanged items are described under [Limits](#limits). In line with our practice for open items, the partly resolved finding will be described once the work is complete.

## What Changed

The changes made in the apps are in version 3.2.59 for Android and iPhone. The other changes are on our servers and apply to everyone.

### Messages and files

- A message is deleted from our server once the recipient's app confirms it has saved it, and in any case 14 days after it was sent. A timer or a burn removes it sooner.
- Files are deleted from our server 14 days after they were sent at the latest. A timer, a recall, a view-once opening or a burn removes them sooner.
- The details stored with a waiting message (sending device, receiving device, time sent) disappear with the message.
- Our nightly database backup no longer contains message contents.

### Who talks to whom

- Since December 3, 2026 (version 3.2.59 of the Android and iPhone apps), a new conversation is stored as two separate records, one for each Hat, that do not name each other. The server can see that a Hat has a conversation, but keeps no record of which two Hats are talking.
- Favourites are kept on the device. The server stores none.
- A channel that has ended is deleted from the server, usually within an hour. A burned Hat is cleared to a bare reservation of its code, so that the code is never issued again.

### Calls

- Call records are deleted within one day after the call ends.
- The call server no longer logs who joined a call.

### Accounts and sign-in

- No sign-in history is kept. No IP address is looked up for its location, and no country is stored with a session.
- A session records the day, not the time, of sign-in and last use. Sessions that can no longer be used are deleted.
- A used or expired email sign-in code is deleted after 10 minutes.
- An email address is kept only with its account. An account created with only a username and passphrase holds no email address and no phone number.
- A deleted account is erased, normally within minutes: the account, its email address, its sign-in records, its notification tokens and its personal Hat details. Its conversations are ended. Payment records are kept as tax law requires.

### Logs

- Web and API request logs contain no IP address and are kept 3 days.
- The server journal is kept 14 days on the server and 30 days in an encrypted copy. It contains no IP or email addresses; Hat, device and account identifiers are replaced by a code that changes every day.
- The apps no longer send call traces or diagnostics to the server.

### Outside companies

- No IP address is sent to any geolocation service.
- Our internal monitoring notices, which pass through a third-party chat tool, carry no Hat code, name, IP address or location.
- The iPhone app is built without the Facebook SDK. It had come with a sign-in library; Facebook login is not offered.
- The sign-in library no longer writes sign-in tokens into the Android system log (version 3.2.59).

### Sharing features and Live Topics

- An anonymous tip stores nothing about its sender.
- Expired or burned Dead Drops, GhostFrames and EchoDrops are deleted one day later. The address of a person who views a Drop is no longer stored in any form.
- What a person follows or listens to in Live Topics is kept on the device, not on the server.

### Server and backups

- Since December 1, 2026 the application database is encrypted on disk, and its key is held only in the server's memory. This protects data in a copied disk or disk backup. It is not a defence against legal process served on us or on our hosting provider.
- Nightly database backups are kept 7 days. The database change log is kept 36 hours.
- Personal data left over from earlier products, and the data of the first group system, was removed from the server.

### Policy

- [Privacy Policy 3.5](https://cityofhats.com/privacy/) (December 5, 2026) states these retention periods and lists what we could hand over if legally required. It is published in seven languages; the English version governs.

## What Is Still Held, and for How Long

| Data | Held until |
|------|------------|
| Undelivered messages, as ciphertext we cannot read | Delivery; 14 days at most |
| A message its sender unsent | Up to 60 days, so that older apps keep hiding it |
| Encrypted files | 14 days at most |
| Call records | One day after the call ends |
| Notification content | 10 minutes after delivery; delivery attempts 7 days |
| Sign-in codes sent by email | 10 minutes after use or expiry |
| Sessions | While usable; the day of sign-in and last use |
| Web and API request logs, without IP addresses | 3 days |
| Server journal, without IP or email addresses | 14 days; 30 days in an encrypted copy |
| Mail server log of addresses mail was sent to, such as sign-in codes | A short, size-limited log |
| Free-use counter for people without an account (IP address) | The end of the month |
| Abuse-rate counter (addresses in scrambled form only) | About one hour |
| Nightly encrypted database backup, without message contents | 7 days |
| Hosting provider's backup of the server disk | 7 days |
| Database change log | 36 hours |
| Problem reports a person chooses to send us from the app | 30 days in our mailbox; mail server backups can hold them about two months longer |

## Limits

- **Backups and the change log.** Our hosting provider's disk backups (7 days) and the database change log (36 hours) can still hold data that was deleted shortly before, including encrypted messages.
- **During a call.** While a call runs, our call server knows which Hats are in it. This is not logged.
- **Notifications.** Notifications never contain message content. On Android the push is an empty wake-up and the phone builds the notification. On iPhone, the alert for a new conversation says only that a message has arrived. How much a notification shows on the lock screen is a setting each person controls.
- **Optional features.** Features that need more data by design are unchanged: location, SIM and voice locks, face verification and certified delivery. Cloud translation and Live Topics AI voices send the submitted text to the providers named in the Privacy Policy, under those providers' own terms. CHECK Intelligence, an automated contact, sends the one value you give it (an email address, phone number, IP address or website) from our server to outside lookup services, under their own terms; we keep no copy of the value or the answer.
- **Hosting.** The service is hosted with DigitalOcean in Toronto, Canada. This was reviewed and left unchanged; keeping little data is the protection.
- **Live Topics.** Three findings concern Live Topics, which is currently switched off. They will be addressed before it returns.
- **Legal review.** The retention periods were written from the code and the servers as they are. They have not been reviewed by a lawyer.
- **The public website.** cityofhats.com is separate from the messaging service and uses Google Analytics, as the Privacy Policy describes.
- **No independent verification.** The maintainers performed these checks. We propose that an independent auditor retest them; see [AUDIT.md](AUDIT.md).

## Where to Read More

- [Technical transparency](https://cityofhats.com/transparency/): what our servers can and cannot see.
- [Privacy Policy](https://cityofhats.com/privacy/): the governing statement of what we collect, keep and could hand over.
- [Security progress](SECURITY-PROGRESS.md) · [Proposed audit scope](AUDIT.md) · [Report a vulnerability](SECURITY.md)
