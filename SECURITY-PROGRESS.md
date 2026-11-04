# Security Review and Remediation Progress

**November 4, 2026.** City of Hats has remediated and verified closure of all three High findings from its September 2026 AI-assisted internal security review. Two findings concerned production API behavior. The third concerned how the supported clients handle decrypted message text when translating it. The internal review covered application code beyond the two cryptographic modules published in this repository.

## November 4 Closure Record

| Original finding | Remediation | How we verified closure |
|------------------|-------------|-------------------------|
| **F-01 · Hat ownership on API operations** | Retired four legacy operations. Their supported replacements enforce ownership when listing channels, reading message history, burning selected channels and publishing device keys. Signed device registration and key replacement reject ambiguous ownership before writing a key. | We checked the public production API with anonymous requests and invalid credentials. In 17 isolated test cases using the deployed server code and synthetic keys, the intended owner could register or replace a key, and rejected requests left keys unchanged. |
| **F-02 · Legacy payout onboarding** | Retired the affected payout and public-sharing routes on the server. Requests to those routes stop before the application processes their contents. | Five read-only production requests returned HTTP 410 (Gone). Isolated tests exercised all 17 retired method and path combinations. Closure covers the public routes. Additional safeguards inside the handlers are tracked separately. |
| **F-03 · Consent for external translation** | Translation defaults to Off. Private translation stays on the device. Sending message text to an external translation service requires explicit consent for one message or for automatic translation. Withdrawing consent stops subsequent and queued sends. | We ran 23 consent and request-dispatch scenarios against each of the web, Android and iOS client bundles for version **3.1.129**. All 69 executions passed. The checks used synthetic messages and intercepted requests in Chromium. We matched the mobile JavaScript to the packaged Android and iOS builds. |

The translation finding is closed for the tested release. **Android build 3569** is the supported build and is available on Google Play. The November tests exercised the packaged client code in Chromium. Physical-device traffic was outside their scope. Whether all older installations have updated remains unverified. [City of Hats on Google Play](https://play.google.com/store/apps/details?id=com.cityofhats.securechannels).

## Status of the Nine Original Findings

| Original severity | Findings | Verified closed | Fix delivered, awaiting validation | Fix outstanding |
|-------------------|---------:|----------------:|-----------------------------------:|----------------:|
| High | 3 | 3 | 0 | 0 |
| Medium | 4 | 0 | 1 | 3 |
| Low | 2 | 0 | 0 | 2 |
| **Total** | **9** | **3** | **1** | **5** |

A finding is closed when the maintainers verify its acceptance criteria for the stated scope. Six findings remain open. These include the Medium finding on translation data retention, whose fix still awaits validation. Work discovered during remediation is tracked separately from the original nine findings.

## Review History and Independent Verification

The September review established the findings and their severity. On October 7, two High fixes had been delivered and one had met its closure criteria. The November 4 verification closes the remaining two. The [October progress record](https://github.com/City-of-Hats/coh-crypto-spec/blob/e2bebfe18cf62ae1f5baaaa1cbe98448c51594c6/SECURITY-PROGRESS.md) preserves the earlier assessment.

City of Hats maintainers performed the closure checks. We are seeking funding for an independent audit and propose that the auditor retest these controls on the versions agreed for that engagement. [Proposed audit scope](AUDIT.md) · [Private vulnerability reporting](SECURITY.md).
