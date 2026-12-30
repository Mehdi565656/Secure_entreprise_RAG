# Limitations

This is a research prototype. **Do not use it with real company data as it is.**

## The system

- **It refuses too often.** It turned down 25 of 226 questions it should have answered (11.1%, goal under 5%). In 16 of the 25, less than half of the needed documents reached the model.
- **It is slow on a laptop.** A question typically takes about 21 seconds, and one in twenty takes more than 33. About 12 of those seconds are reranking on the processor.
- **A poisoned document can still mislead its reader.** The system can limit what such a document does, but it cannot tell that a well-written claim is false.
- **Attacks can still work.** 2 of 295 did, and public attack collections do not cover future ones.
- **Response time may reveal something** about hidden documents. This was not measured.
- **Each question is searched by itself.** A follow-up such as "and for managers?" may find little.
- **It runs as one process on one machine.** Sessions and rate limits are kept in memory, and the connections are not encrypted. A real deployment needs TLS and shared storage for both.
- There is no page for uploads or old conversations.

## The evaluation

- **The company, its people and its permissions are synthetic.** An AI review found 13 of 120 access labels implausible (10.8%). That makes the company less realistic, but not the leak tests, which compare the system with the labels as they are.
- **No person has scored the answers.** The 50 answers that check the automatic judge were scored by an AI. The judge agreed with it on only 60% of the facts and was too generous, so the reported 82.6% of correct answers is probably too high. In the AI's own scoring, 24 of the 50 answers contained every expected fact.
- **One small model was tested.** Another one may follow attacks more or less often. The leak results do not depend on the model.
- **The attacks ran once.** Three runs of 60 questions gave identical answers.
- **Few attacks were written against these defences:** 24, by the same AI that helped to build them.
- **The scores are not official results** of EnterpriseRAG-Bench, because they use a subset of it.
- **Nobody outside the project has audited the security.**

The [threat model](threat-model.md#accepted-risks) has the full list of accepted risks, and the [decisions](decisions.md) explain where the project differs from its plan.
