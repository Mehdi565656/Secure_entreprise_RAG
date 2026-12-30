# Architecture

How the system answers a question, and where each permission check happens. The threats behind it are in the [threat model](threat-model.md), and the S and F numbers refer to the [plan](../SECURE_RAG_PLAN.md).

**One rule explains most of the design: the language model is never the security boundary.** Text that a user may not read is removed before any model sees it, so it does not matter what a model can be talked into.

## How a question is answered

```mermaid
flowchart TD
    B[Browser] -->|session cookie| A[FastAPI: who is this?]
    A -->|1 groups of this user| F[(OpenFGA)]
    A -->|2 vector and keyword search| P[(PostgreSQL<br>row-level security)]
    P --> C1{3 OpenFGA: may the user<br>read each candidate?}
    C1 --> R[4 Reranker]
    R --> C2{5 OpenFGA: still allowed?}
    C2 --> L[6 Language model]
    L --> G[7 Output guard]
    G --> S[8 Audit entry]
    S --> B2[Answer with citations]
```

| Step | What happens | Code |
|---|---|---|
| Sign-in | Keycloak signs the user in. The token's signature, issuer, audience and expiry are checked, and the user must be active in `users`. The browser only gets a random cookie. | `api/signin.py`, `auth/tokens.py` |
| 1 | OpenFGA gives the user's current departments, projects and groups. | `auth/openfga.py` |
| 2 | One transaction sets the company and groups. PostgreSQL then finds 50 passages by meaning and 50 by keywords, only among rows the user may read, and the two lists are merged. | `db/session.py`, `retrieval/search.py` |
| 3 | Every document found is checked in OpenFGA, because PostgreSQL's copy of the permissions can be a second old. | `retrieval/authorized.py` |
| 4 | The best 30 passages are scored by a second model. At most 8 are kept, and 2 for each document. | `retrieval/search.py` |
| 5 | The documents of those passages are checked once more. | `retrieval/authorized.py` |
| 6 | The model gets the passages as JSON lines with a trust label, apart from its instructions. It has no tools. | `generation/` |
| 7 | The whole answer is checked before anyone sees it: invented citations, images, links and secrets are removed. Without a valid citation it becomes "I don't have enough information to answer that." | `guards/output.py` |
| 8 | User, document IDs, decision and time are saved. The question is saved only as a keyed code. | `audit/log.py` |

A follow-up question reuses an earlier answer only if the user may still read **every** document behind it (`retrieval/history.py`).

If OpenFGA, Keycloak's keys or PostgreSQL do not answer, the user gets an error without documents. There is no weaker fallback.

## Services

`make up` starts all of these with Docker Compose. Only two ports are open, and only to your own machine.

| Service | Job | What it cannot do |
|---|---|---|
| `app` (port 8000) | Pages and API | Change documents or permissions in PostgreSQL, or change the audit log |
| `keycloak` (port 8080) | Accounts and sign-in | |
| `openfga` | Decides who may read what | |
| `postgres` | Documents, passages, conversations, audit log | |
| `permission-worker` | Copies permission changes from OpenFGA to PostgreSQL | Read documents |
| `ingestion` | Stores and deletes uploaded documents | |
| `parser` | Opens uploaded files | Reach any network, or write to disk |
| `setup`, `postgres-roles`, `openfga-migrate` | Prepare the databases, then stop | |

The language model runs outside Docker in Ollama, or at Anthropic if `.env` says so. The baseline and the evaluation have their own database and permission server, which the application cannot reach.

## Permissions

OpenFGA is the source of truth. The rules are in [`policies/model.fga`](../policies/model.fga):

| Sensitivity | Who can read |
|---|---|
| `public_internal` | Every employee of the company, but no contractors |
| `department` | Members of the department or of the linked project |
| `confidential` | Managers of the department, and people or groups with a grant |
| `restricted` | Only people or groups with a grant |

Contractors read only documents of their own projects. Being an auditor opens the audit log and no documents. Admins manage grants without being able to read the text.

PostgreSQL holds a copy in `document_acl` so that the search can filter quickly. The two can differ for about a second:

- **After a grant**, the document appears a moment later.
- **After a revocation**, steps 3 and 5 already refuse it, even if the copy is old.

A row in `permission_outbox` is written before each change, so a crash in between only delays the copy.

## Uploads

```mermaid
flowchart LR
    U[Upload] --> Q[(Queue)] --> W[ingestion] <-->|Unix socket| P[parser<br>no network]
    W --> D[(Documents<br>and passages)]
```

1. The app checks the department, size and type, and puts the file in a queue.
2. The parser turns it into text and removes hidden and active content.
3. The worker looks for secrets, personal data and text that gives orders to an AI. A file with a secret is not stored.
4. The rest is cut into passages of about 400 tokens, embedded and stored. A flagged document stays searchable, but the model sees it as `suspicious`.

## Search method

The search compares the question with **every** readable passage instead of using an approximate index. In the [final evaluation](../reports/final/results.md) the index missed up to a third of the best passages when a user could read about 10% of the text, and more without pgvector's iterative scans. Exact search took 0.4 seconds for 213,000 passages. A much larger collection would need a tuned index.

## Folders

| Folder | Contents |
|---|---|
| `src/secure_rag/` | The application |
| `migrations/`, `policies/`, `deploy/` | Tables, permission rules, and settings of PostgreSQL and Keycloak |
| `evals/` | Datasets, the baseline, the independent referee, and all measurements. The application never imports it. |
| `tests/` | `security/` holds the tests that must never be weakened |
| `reports/` | Saved runs. Every published number comes from here. |
