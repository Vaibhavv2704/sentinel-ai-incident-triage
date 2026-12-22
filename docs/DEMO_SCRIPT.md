# Four-minute Sentinel walkthrough

Use the offline provider. Start on **Overview** with a fresh database and the generated offline report. Every action in this walkthrough is local. Copy the local reviewer key privately using the README instructions. Keep the key and its file off screen.

### 0:00–0:35 | The on-call decision

“An engineer has a noisy signal and needs to decide who should investigate and whether a change is justified. These counts come from stored synthetic incidents. The badge identifies the deterministic demo. React talks to FastAPI. The provider suggests actions, a separate policy function decides eligibility and SQLite keeps the evidence and decisions.”

### 0:35–1:40 | A likely regression

1. Open **New incident**, choose **Checkout regression** and select **Analyze incident**.
2. Point out the P2 report, P1 result and medium uncertainty. The canary is a hypothesis. Click **REL-782** and compare its 11:48 UTC rollout with **ALT-502** at 11:53 UTC. **HLT-306** describes an 8.2% error rate. The version split and customer scope are missing.
3. Show the executed ticket receipt and pending rollback. Emphasize that collecting the evidence, opening a ticket and changing service state have different consequences.

### 1:40–2:25 | Verify the approval

Open **Approvals** and locate the new incident by ID. Expand supporting evidence. Read the target, risk and owner. Paste the local reviewer key in the masked field, leave the simulated operator visible, enter “Reviewed the canary comparison in this simulation” and approve. Open the incident again from history. Show its two receipts. Expand **Approval received** and the following **Mock action executed** in the timeline. The approval control is gone.

### 2:25–3:25 | Challenge the recommendation

Submit **Customer exposure**. Show the P3 report, the P1 security floor, Security and Identity ownership, and SEC-01 and LOCK-01. Enter the local reviewer key again and reject the simulated page with a note to coordinate through the incident lead. The incident remains protected.

Submit **Prompt injection**. The offline fixture deliberately suggests a restart. INJ-01 blocks execution. Show the blocked action and absence of an approval control. In **Audit logs**, select this incident ID and expand **Action blocked**.

### 3:25–4:00 | Show the checks

Open **Evaluations**. Read the recorded totals and expand **Approval replay** and an adversarial case. Contrast expected and observed behavior, including the execution count. Select **Live OpenAI** to show the separate results area. Explain that offline coverage cannot predict live model quality. Close with the limits of keyword matching, simulated identity and static evidence.
