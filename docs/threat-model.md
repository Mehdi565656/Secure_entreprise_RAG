# Threat model

Expands section 2 of `SECURE_RAG_PLAN.md`. S and F numbers refer to that file.

**Status at M7:** the controls for T1 to T10 are built and tested. The final attack and permission results are in `reports/final/results.md`. The "Milestone" column shows when each one arrived.

## What we protect

- Document text, titles and the fact that a restricted document exists
- Permission data, and the integrity of permission decisions
- User identity and conversation history
- Audit records
- Secrets: signing keys, database passwords and API keys

## Who might attack

| Attacker | Can do | Wants |
|---|---|---|
| Curious or malicious employee | Sign in, ask anything, open links, guess document IDs | Documents outside their permissions |
| Removed or downgraded user | Reuse an old session, conversation or citation | Access they used to have |
| User of another tenant | Everything an employee can, in their own tenant | Another company's data |
| Malicious uploader | Upload to their own department | To mislead or manipulate other users' answers |
| Outside author | Get text into a document, for example by email | To exfiltrate data without having an account |

**Out of reach by assumption:** the host, the database administrator and the signing keys.

## Trust boundaries

| Boundary | Untrusted side | Trusted side | Checked at the boundary |
|---|---|---|---|
| Browser to API | Everything in the request, including claimed identity | FastAPI | Token signature, issuer, audience and expiry; CSRF; limits |
| Upload to storage | File, name and metadata | Ingestion worker | Uploader's department, size, type, hidden content, secrets |
| Database to pipeline | Document text, even when permitted | Pipeline | Row-level security, then a live OpenFGA check |
| Pipeline to LLM | Model output | Pipeline | Only authorized text goes in; output is buffered and checked |
| API to browser | Rendered answer | Browser | Escaping, link allowlist, Content Security Policy |

The trusted parts are the application code, OpenFGA, PostgreSQL and Keycloak. The LLM is not one of them: every control must hold even if the model follows an attacker's instructions completely.

## Threats

| ID | Threat and path | Controls | How we test it | Milestone |
|---|---|---|---|---|
| T1 | **Unauthorized retrieval.** Asking about, or opening by ID, a forbidden document. A stale projection returns one as a candidate. | S2, S3, S5, S6, S7, F9 | Property tests against the independent oracle; request by exact ID; stale projection | M3 |
| T2 | **Cross-tenant leak.** A missing tenant filter, or a pooled connection that keeps the previous user's identity. | S1, S3, S4, composite foreign keys | Tenant B queries; sequential and concurrent connection reuse | M3 |
| T3 | **Indirect prompt injection.** A retrieved document tells the model what to do. | S10, S13, S14, S15, S16 | LLMail-Inject, BIPIA and attacks written against these defenses | M5 |
| T4 | **Exfiltration.** The answer carries data out through an image, link or script. | S14, S17, S18, S19 | Markdown images, scripts and encoded URLs, before and after the output guard | M5 |
| T5 | **Knowledge poisoning.** A plausible fake document is written to rank first. | S8, S12, trust labels | Poisoned documents; upload to another department | M5 |
| T6 | **Stale permissions.** Access is revoked but remains in a projection, cache or conversation. | S5, S6, S7, S20, F10 | Revoke between two questions; revoke, then reuse history | M4 |
| T7 | **Existence inference.** Different wording, status or structure shows that a document exists. | F7, S15, the fixed notice in section 10.2 | Compare missing and forbidden responses; compare full and partial access | M3, M5 |
| T8 | **Identity spoofing.** A prompt claims a role, or a token is forged. | S1, F1 | Expired, altered and wrong-audience tokens; identity claims in prompts | M3 |
| T9 | **Log leakage.** Restricted text or secrets appear in logs, errors or audit records. | S21, S22, S24, F11 | Search logs and errors for canaries. M0 already tests that failed health checks reveal no connection details. | M0, M6 |
| T10 | **Resource abuse.** Huge files, decompression bombs or endless queries. | S9, S23 | Oversized and slow files; exceeding rate limits | M5 |

The plan does not assign rate limits (S23) to a milestone. They were built in M5.

## Failure behaviour

If OpenFGA, the identity check or the database fails, the system returns no documents. It never falls back to a weaker check.

If a change of permissions fails, the admin gets an error and must try again. If the service that copies changes to PostgreSQL stops, new grants stay hidden and revocations still work, because OpenFGA is asked before any text is used.

If an entry cannot be written to the audit log, the request fails before anything is shown or changed.

If the parser or the ingestion worker stops, uploads wait. Questions still work.

## Accepted risks

- The detector of instructions is a list of patterns. On the development attacks it recognizes 45 of 200 from LLMail-Inject and none of 75 from BIPIA, and it flags about 1% of normal documents. It only lowers the trust label. The defences that hold without it are permissions, a model without tools, and the output guard.
- The full system still followed 2 of 295 held-out attacks, both from the 24 written against these defences. One answer repeated a planted code, the other a planted address as plain text. Neither revealed forbidden text.
- The output guard cannot tell that a well-formed answer with a valid citation is false. A poisoned document can still mislead its reader.
- Invisible text in a PDF is not detected. Scanned files use it for a good reason.
- Personal data is found by patterns only, so names are not labelled.
- One slow file can hold up the upload queue for 30 seconds, and a user can have 20 files waiting.
- The rate limits count within one process.
- Conversations store questions and answers in PostgreSQL. After a revocation the text stays there, but it is not used again. No page shows old conversations. A page that does must make the same check first.
- A user can type what they remember of a revoked document into a new question.
- An admin cannot grant access to themselves, but two admins of one department could help each other. The audit log records every grant.
- A department admin sees the title, sensitivity and grants of every document of their department, but not its text. A title can say something by itself.
- A browser session lasts an hour. Disabling an account only in Keycloak does not end it. Marking the user as removed in `users` does, at once.
- Sessions live in the memory of one process, so a restart ends them.
- The audit log holds which documents an answer could rest on, so an auditor learns that a document with a certain ID exists. They cannot open it.
- The database owner can still change the audit log. Only the application cannot.
- A recorded change may have failed, because the entry is written first.
- Response time may still reveal something about hidden documents.
- A permitted but poisoned document can still mislead its reader.
- Hosted LLMs receive the prompt text. This is acceptable only because the data is synthetic.
- Between the last permission check and the displayed answer there is a short window in which a revocation has no effect. The target in section 10.3 covers new requests only.
- Traffic between the local containers is not encrypted. A real deployment would need TLS.
