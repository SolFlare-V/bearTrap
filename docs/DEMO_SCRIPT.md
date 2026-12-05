# Five-minute demo script

Goal: show that BearTrap keeps an attacker busy and turns what it learns into protection for real servers.
Everything in the guided demo is **simulated** (documentation-range addresses, labelled "Simulated" in the dashboard).

**Before you start** (once): `powershell -ExecutionPolicy Bypass -File .\demo.ps1`, sign in at http://127.0.0.1:8081, open
Overview > Guided demo and press **Clear demo data** so the screen is clean.

| Time | Do | Say |
|---|---|---|
| 0:00 | Show the attacker portal (8080) and the dashboard (8081) side by side. | "A fake finance admin console. Real attackers think it is real; nothing behind it is." |
| 0:30 | Guided demo > pick **Bot** > Start. | "A scripted attacker tries SQL injection and walks into the fake server." |
| 1:00 | Live attack map: the marker moves; **Attacker time wasted** counts up. | "Every command is answered believably and slowly. Bots are slowed harder; people never are." |
| 1:45 | Open the session > **Dossier**: profile with its reason, MITRE tags, "Origin and trace". | "The label comes from timing and behaviour, with the reason shown. These are heuristics, not certainty." |
| 2:15 | Vaccines tab > **Defence activity**: a rule was **auto-applied**; toast "Rule auto-applied"; the gateway check says the sample request now gets 403. | "No click. The rule passed a normal-traffic test first, it expires on its own, and one click undoes it." |
| 3:00 | Press **Pause auto-apply**, then resume. Point at the audit log. | "A person can always stop it, and every action is logged." |
| 3:30 | Pick **Human** and run. Wait for the canary alert; open **Origin and trace**. | "A planted credential was used. We see where it was used from." |
| 4:15 | Press **Nginx rules**, **Sigma detections**, **Hardening checklist** under "Take it to your real servers". | "This is the point: what we learned becomes rules and a checklist for real servers. A person reviews them; nothing is deployed from here." |
| 4:45 | Open the "How the layers fit together" strip. | "Decoy, model guard, detection, auto-vaccination, then your servers." |

## If something goes wrong
- **No AI model (offline):** unknown commands still get a plain shell error and the rest of the demo works. Say so; do not claim the AI answered.
- **Sign-in locked out** (5 wrong tries): `docker compose restart backend`.
- **Dirty screen:** Guided demo > **Clear demo data**.

## Honest limits to say out loud
- Bot / human labels are rule-based heuristics.
- Auto-applied rules protect the gateway that runs BearTrap; real servers get the exported files, reviewed by a person.
- The model guard's held-out catch rate is 80% on our own 15 test phrases (`docs/red-team-run.txt`), not a public benchmark.
