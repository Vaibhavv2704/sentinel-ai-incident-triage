# AI-use note

Codex assisted with the implementation, synthetic data, tests, documentation and follow-up reviews. The instructions specified fictional inputs, traceable evidence, structured recommendations, independent safety rules and human approval for consequential actions.

A single FastAPI workflow and SQLite keep the decision path easy to inspect. The provider suggests a classification, uncertainty, next steps and a tool name. Server code validates the evidence, sets severity floors and constructs tool parameters. The operator controls gated actions.

Review exposed a misleading behavior. A card formatting issue could match an unrelated timeout ticket, receive low priority and open another ticket. New tests reproduced that failure. The fix requires matching symptoms and requests comparison details for a likely duplicate. Separate tests check that a protected report still escalates.

Automated verification ran 115 tests, including 29 offline cases. The evaluation runner compares actual actions, persisted receipts and audit events with expected outcomes. Independent mock HTTP responses exercised the OpenAI adapter and failure handling. TypeScript and the production build passed. Browser checks covered approval, rejection and a stale decision. These checks were AI-assisted. Live model quality remains unmeasured, and citation checks cannot establish causality.
