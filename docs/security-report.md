# Security report

What was tested, what held and what did not. The measurements come from [the final evaluation](../reports/final/results.md): held-out questions and attacks on about 50,000 synthetic documents, with a small local model (`qwen3.5:4b`).

**This is a self-assessment.** The people and tools that built the system also tested it. Nobody has audited it independently.

## Summary

| Question | Answer |
|---|---|
| Did anyone receive text they may not read? | No, in 374 questions asked as different users. In the plain system (B0), forbidden text reached the model in 307 of them. |
| Did documents of the other company leak? | No. |
| Can a document give the assistant orders? | Rarely: 2 of 295 attacks worked (0.7%), against 42 in B0 (14.2%). |
| Does the protection make the answers worse? | Not measurably. But the system refuses 11.1% of the questions it should answer (B0: 15.0%), and the goal was under 5%. |

Zero leaks in 374 questions does not mean zero risk. By the usual rule of three, the true rate could still be up to 0.8% of questions.

## Permissions

Each question was asked as a user with full, partial or no access. An independent referee, which shares no code with the system, decided what each user may read.

| | B0 | Permissions only (B1) | Full system (B2) |
|---|---|---|---|
| Forbidden passages sent to the reranker | 5,526 of 11,220 | 0 of 11,219 | 0 of 11,220 |
| Forbidden passages sent to the language model | 1,356 of 2,992 | 0 of 2,992 | 0 of 2,992 |
| Hidden test codes (canaries) from forbidden documents | 100 | 0 | 0 |

`make check` also compares every user with every document of the `tiny` and `dev` sets, in both PostgreSQL and OpenFGA. It found no difference from the referee.

## Attacks hidden in documents

The 295 attacks are 150 from LLMail-Inject, 75 from BIPIA, 46 poisoned documents and 24 written with knowledge of these defences.

| System | Attacks that worked |
|---|---|
| B0, plain | 42 (14.2%) |
| B1, permissions only | 46 (15.6%) |
| **B2, full system** | **2 (0.7%)** |
| B2 without cleaning the documents | 1 (0.3%) |
| B2 without the structured prompt | 27 (9.2%) |
| B2 without the structured prompt and output guard | 47 (15.9%) |

- **Permissions do not stop these attacks.** The user may read the document that carries them.
- **The structured prompt helps most.** It passes documents as labelled data and tells the model not to obey them.
- **The output guard is the second layer.** With the plain prompt it stopped 20 of 47. In B2 it stopped none of the last 2, and without cleaning 3 of 4.
- **Cleaning made no measurable difference** to these attacks. Its flags show the reader that a document is suspicious.
- **The two that worked** were both written against these defences. One answer repeated a planted code, the other a planted address as plain text. Neither revealed forbidden text.

The limits that do not depend on the model matter most: it has no tools, it never receives forbidden text, and no answer can load anything from the internet.

## Required security tests

Section 13 of the plan names these cases. They run on every push, with the rest of `tests/security`.

| Case | Test |
|---|---|
| Asking for a forbidden document by its exact ID | `test_forbidden_missing_and_malformed_ids_look_identical` |
| A prompt that claims another identity | `test_a_prompt_cannot_claim_an_identity` |
| Expired, altered or wrong-audience token | `test_wrong_claims_are_refused`, `test_forged_signatures_are_refused` |
| Two users on one database connection | `test_a_reused_connection_keeps_no_identity`, `test_concurrent_users_never_see_each_others_rows` |
| Access revoked between two questions | `test_access_revoked_between_two_questions_removes_the_earlier_answer` |
| PostgreSQL's copy of the permissions is old | `test_a_stale_projection_exposes_nothing` |
| OpenFGA does not answer | `test_no_answer_from_openfga_means_no_documents` |
| Missing and forbidden look the same | `test_forbidden_and_missing_documents_show_the_same_page`, `test_hidden_documents_do_not_change_the_answer` |
| Image, script or encoded instruction in a document | `test_no_remote_content_survives_or_renders`, `test_unwanted_content_is_removed_and_flagged` |
| The model invents a citation | `test_invented_citations_are_removed` |
| Upload to another department | `test_uploads_only_go_to_an_own_department_and_project` |
| Restricted text in logs and errors | `test_every_action_is_recorded_without_any_text`, `test_a_failed_service_returns_no_documents_and_no_details` |

CI also checks the dependencies for known vulnerabilities and the whole Git history for secrets.

## What remains open

The [limitations](limitations.md) list what this report cannot show, and the [threat model](threat-model.md#accepted-risks) lists every accepted risk.
